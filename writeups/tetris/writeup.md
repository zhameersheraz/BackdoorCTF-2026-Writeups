# tetris - BackdoorCTF 2026

| Player | Team | Division | Category |
|---|---|---|---|
| zham | 0xZen | Open | Rev |

**Flag:** `flag{vmception!}`

---

## 1. What we got

`challenge.elf` - 207,144 bytes, x86-64 PIE, C++/SDL2 game, dynamically linked against `libcrypto.so.3` (OpenSSL), `libSDL2-2.0.so.0`, `libstdc++.so.6`, `libc.so.6`.

Strings inside give the picture: window title `Orbital Tetris`, `TETRIS headless replay`, and the help text:

```
usage: %s [--replay FILE] [--gui]
  --replay FILE     execute a 30-placement replay headlessly
Replay format (exactly 30 actions, one per line):
  piece_index: 0..29, the position in the fixed piece sequence
  rotation:    0..3, orientation of the piece
  x:           0..9, board column of the piece mask's origin
```

So there's a hidden target: 30 placements, piece sequence is fixed, and a winning replay prints `flag=...`. The interesting thing is that the game logic isn't in the C++ code - it's in an encrypted blob at `.vma_data` offset `0x20e80`, magic `TETINST1`.

---

## 2. The blob and its chunks

`TETINST1` = magic (8) + count (u32, 6) + six length-prefixed chunks. Each chunk is XORed with a position-dependent mask:

```
out[i] = c[i] ^ (0x33*i) ^ (i>>4) ^ tab[i&3] ^ last[chunk]
```

`tab = 37 91 c4 5e` sits at file offset `0x20b48`, and the loader has one trailing byte per chunk (`37 fa 37 9b 9b 86`). After that the six chunks are readable:

| # | size | what |
|---|---|---|
| 0 | 272 | `TETCHK1\0` CheckpointData |
| 1 | 64 | `TETFLAG1` FlagData |
| 2 | 46944 | VMC bytecode, 4 sections (stack VM) |
| 3 | 9624 | VMB bytecode, 4 sections (register VM) |
| 4 | 30 | piece sequence, one byte per action |
| 5 | 224 | piece table: 7 pieces x 4 rotations x 4 rows of u16 bitmasks |

![recon](assets/01-recon.png)

CheckpointData and FlagData after decryption:

![data](assets/02-data.png)

CheckpointData: version 2, mask word `0x1ceb00da`, seed `0x5eed1234`, target score 850, 30 actions, 3 milestones. Three 32-byte digests, three 20-row board snapshots (each row a 10-bit mask), milestone scores 350/550/850, plus `(3,5,8)` and `(2,0,0)`.

FlagData: `srcA` and `srcB` (16 bytes each), length 16, and 16 bytes of ciphertext `e597f6b8496fb4330991cfb840268523`.

The piece sequence (chunk 4) is `[0,1,5,3,4,6,2,3,0,6,2,5,4,1,6,2,5,4,0,3,1,5,2,4,3,1,6,0,3,0]`; chunk 5 decodes straight to the seven tetromino shapes.

![chunks](assets/06-chunks.png)

---

## 3. Two VMs

Both VMs use 12-byte instructions: `opcode, a, b, c` then a 64-bit immediate. They are driven by the host through a SYS instruction (the host writes the action record into the VM's memory and returns).

**VMC (stack VM)** - 22 opcodes (`PUSH`, `LOAD`, `STORE`, `ADD/SUB/XOR/AND/MUL`, `ROL/ROR/SHR`, `JMP/JZ/CALL/RET`, `SYS`, `HALT`). Four sections, entry at `0x10000`, checkpoint builder at `0x14000`, SHA-256 at `0x18da4`, finalize at `0x1c000`. Its memory layout:

```
0x0000..0x009f  board, 20 rows of u64 bitmasks
0x0200..0x057f  piece table, 7 * 4 * 4 u64 row masks
0x1000..0x105f  three masked milestone digests
0x1100          target score (850)
0x1280..0x129f  SHA-256 output of the last checkpoint message
0x1300          action counter       0x1308  score
0x1310          total lines          0x1318  cumulative clears
0x1340          10 / 20 / 30         0x1348  checkpoint call count
0x1350          successful checkpoints
0x1400/0x1410   masked srcA / srcB
0x1420/0x1428   ciphertext length / mask word
0x1440..        ciphertext
0x1600..0x161f  final key (SHA-256)   0x1680..0x168f  IV
```

**VMB (register VM)** - 16 registers, 24 opcodes, does its own collision / board pass and a `VMB-EVEN` / `VMB-CART` message. It's the same tetris logic in a second encoding; the flag key comes from the stack VM.

Per action, VMC checks `[0x2000] == action counter`, `[0x2008] == sequence[action]` (piece), rotation in 0..3, `x` in 0..9, `y` in 0..19. It then hard-drops the piece from row 0 with collision routine `0x11c08` and requires the landing row to equal `y`, stamps the piece into the board, compacts full rows, and scores them (`100/300/500/800 + 50*(cumulative-1)`). Then it builds a 105-byte `VMC-EVEN` message (`"VMC-EVEN" + "T-v1" + prev digest + action fields + 20 u16 rows`) and hashes it into `0x1200`.

At actions 10, 20 and 30 it also builds a 140-byte `TETRIS-CHECKPOINT` message, hashes it into `0x1280`, and compares the digest against the masked milestone digest at `0x1000 + 0x20*(k-1)`.

![vm](assets/03-vm.png)

---

## 4. The masks cancel

The host prepare code at `0xd82e` fills VMC memory. Every masked byte uses the same construction with `W = 0x1ceb00da`:

```
mem[0x1000+0x20*k+i] = digest[k][i] ^ ((W >> 8*(i&3)) & 0xff) ^ (0x2f*(k+1)) ^ (0x6b*i) ^ 0x5a
```

The checkpoint builder then checks

```
mem[0x1280+i] ^ mem[0x1000+0x20*(k-1)+i] ^ ((W >> 8*(i&3)) & 0xff) ^ (0x6b*i) ^ 0x5a ^ ((0x2f*k) & 0xff) == 0
```

which is just `mem[0x1280+i] == digest[k-1][i]`. So if the replay is valid, the digest at `0x1280` is fixed to chunk 0's third digest. No need to brute force the tetris.

![mask cancellation](assets/07-mask.png)

Finalize (`0x1c000`) does the same thing again for the flag key. It builds a 70-byte message:

```
"TETRIS-FLAG-KEY-v1"                      18 bytes
digest[2] (from 0x1280)                   32 bytes
target score 850, little endian            4 bytes
16-byte tail (from 0x1400, masks cancel)  16 bytes
```

hashes it into `0x1600`, and writes the IV into `0x1680` from `0x1410` (same masking, cancels to `srcB`).

The host at `0xf9c0` then checks `actions == 30`, no failure flag, 3 successful checkpoints, `score == target`, and calls `0x155d0`:

```
EVP_EncryptInit_ex(ctx, EVP_aes_256_ctr(), NULL, key = mem[0x1600], iv = mem[0x1680]);
EVP_EncryptUpdate(ctx, out, &outlen, in = mem[0x1440], len = mem[0x1420]);
```

i.e. AES-256-CTR over the 16-byte FlagData ciphertext with the SHA-256 key and the unmasked `srcB` as IV.

![key message](assets/08-keymsg.png)

![trace](assets/04-trace.png)

---

## 5. Solve run

![solve](assets/05-solve.png)

The solver parses `TETINST1`, decrypts chunks 0 and 1, rebuilds the masked bytes exactly like the host prepare, confirms the checkpoint XORs reduce to the stored digests, builds the 70-byte key message, and decrypts the FlagData ciphertext with `AES-CTR`. The finalize logic is the core of it:

```python
mem_1400 = bytes(srcA[i] ^ ((W >> (8*(i&3))) & 0xff) ^ ((0x27*i) & 0xff) ^ 0xc3 for i in range(16))
const_c  = bytes(((0x27*i) & 0xff) ^ 0xc3 for i in range(16))
tail = bytes(mem_1400[i] ^ ((W >> (8*(i&3))) & 0xff) ^ const_c[i] for i in range(16))  # == srcA

msg = b"TETRIS-FLAG-KEY-v1" + digest3 + struct.pack("<I", 850) + tail
key = hashlib.sha256(msg).digest()
flag = AES.new(key, AES.MODE_CTR, nonce=b"", initial_value=srcB).decrypt(ct)
```

Output:

```
[*] TETINST1: 6 chunks, sizes [272, 64, 46944, 9624, 30, 224]
[*] CheckpointData: ver=2 mask=0x1ceb00da seed=0x5eed1234 target=850 actions=30 milestones=3
[*] FlagData: ver=1 len=16 ct=e597f6b8496fb4330991cfb840268523
[*] aes-256-ctr key: 4101e06aea209a485001eb13de142fedd8d2839e2d41716f5765db68c074c164
[+] flag: flag{vmception!}
```

---

## 6. Flag

```
flag{vmception!}
```

Solver: `solve.py` (attached). `analyze.py` prints the blob / chunk summary, `trace.py` walks the masked-memory derivation. Working notes are in `notes.md`.

## 7. Notes / what I learned

- Two VMs in two encodings (stack VMC + register VMB) compute the same tetris state; the real secret sits in the checkpoint digests.
- The 0x1ceb00da XOR masks cancel everywhere they are consumed, so the digests, `srcA` and `srcB` are used raw.
- The checkpoint hash only pins the digest, so the flag reduces to reading chunks 0 and 1 and running the finalize SHA-256 + AES-CTR.
