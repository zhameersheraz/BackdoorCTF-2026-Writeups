# fun-n-games - BackdoorCTF 2026

| Player | Team | Division | Category |
|---|---|---|---|
| zham | 0xZen | Open | Rev |

**Flag:** `flag{j1t_d3t0ur_m4st3rm1nd_d0m1n0_st4t3_4l1gnm3nt}`

---

## 1. What we got

One attachment: `challenge`, 8,145,544 bytes, a static AArch64 ELF. Rev, 304 points, author `m3rcer`. No remote service, just a binary that is a game inside a wrapper inside a ptrace parent.

![recon](assets/05-recon.png)

## 2. The outer wrapper

`challenge` is a static AArch64 ELF (entry `0x401d40`, main `0x4016c0`). Main does the usual thing:

1. HKDF-SHA256 with the 32-byte IKM at `0x693fa0` and info `b"a\x00"` gives a 32-byte key.
2. AES-256-CBC (IV at `0x693f90`) decrypts the blob at `0x6940c0` into `inner.elf`, 4,082,304 bytes. Its SHA-256 matches the 32 bytes stored at `0x694090` (`c6ef5016...086a3`). `decrypt_inner.py` does this and writes `inner.elf`.
3. The inner ELF goes into a memfd. `0x402950` forks, the child does `PTRACE_TRACEME` + `execveat(memfd, AT_EMPTY_PATH)`, and the parent stays alive as a ptrace driver.

The parent/child pair is the actual challenge runtime. Every inner trap is a `brk #0`: the driver reads `x0` as a pointer to a 0x60-byte state struct that starts with `6202PART`, dumps it with `PTRACE_PEEKDATA`, dispatches on the opcode at `+8`, writes a response back with `PTRACE_POKEDATA`/`SETREGSET`, and resumes the child.

qemu-user does not implement ptrace, and the outer even checks for that (it has a "ptrace unavailable" string). So I ran the pair in a small Unicorn AArch64 emulator, `emu.py`, with clone/fork, execveat from a memfd, wait4, PEEK/POKE/GETREGSET/SETREGSET and the `brk` traps. That way the whole game can be played and every state field inspected.

![arch](assets/04-arch.png)

## 3. The game inside

The inner prompts on stderr. First a Mastermind round: `guess 1/10>`, 4 digits. The secret is `5 2 4 5` (read straight out of the driver state at `D+0x80`), so `5245` gives `solved in 1`.

Then three hands of six dominoes. Each move asks:

```
end (l/r)> 
tile 1/6> 
call> 
```

The hands are fixed once the Mastermind answer is known (the deal is HMAC-derived from the key and hand counter):

| hand | L | R | tiles |
|---|---|---|---|
| 1 | 5 | 1 | (0,2) (0,5) (0,3) (6,6) (2,6) (0,1) |
| 2 | 2 | 1 | (1,3) (2,4) (1,5) (0,0) (0,4) (3,5) |
| 3 | 3 | 0 | (0,2) (3,6) (1,6) (1,2) (1,4) (1,1) |

![hands](assets/06-hands.png)

### 3.1 The per-move VM

Before validating a move the inner builds a 256-entry opcode map for that move: `H2 = HMAC(S+0x88, 0x16 0x00)`, `H3 = HMAC(H2, 0x17 0x00 cmd)`, then a Fisher-Yates shuffle of `0..255` using bytes of `SHA256(H3 || u32le ctr)` from index 31 down, and inverts the permutation. The program at `0x697c88` (0x4a bytes, same for every move) decodes with that map to:

- if `end != 0` (`r`) take `out[1]` (R) else `out[0]` (L), compare with `d1`; mismatch fails.
- `CALL_1C(d1,d2)`, and if it returns nonzero, accept with that status.
- `out[2] += d1 + d2`, update the chosen end to `d2`, `out[6] = CALL_1D(call)`, accept.

The VM writes `{status, out[0], out[1], out[2], out[6]}` back to the caller's stack (`sp+0xb0`), and the inner increments `S+0x2ec` only when `status == 0`. The final stage requires `S+0x2ec == 18`, so all 18 placements have to succeed.

### 3.2 The outer's rules

The outer keeps the game state `D` (0x138 bytes) behind the traps:

- `CALL_1C` (opcode 4, `state+0x10 == 0x1c`): once per move; tile must be in hand (49-bit mask at `D+0x92`, index `min*7+max`) and unused (`D+0xc3`). On success it marks it used, increments `D+0x120`, and does `score (D+0xf4) += d1 + d2`.
- `CALL_1D` (opcode 4, `state+0x10 == 0x1d`): once per move. The check is `score > 4` and `(score * 0xcccd) & 0xffff <= 0x3333`, which is exactly `score % 5 == 0`. If so and `call == score // 5`, it banks a bonus: `D+0x118 += score // 5`, `D+0x11c++`, `D+0x11a = 1`. Any other call just sets `D+0x11a = 0`.
- Opcode 3 finalizes the move: `HMAC(D[0..0x20], 04 00 || token || cmd || status || score || call || bonus flag || bonus sum || step)` becomes the new 32-byte token `D+0xf6`. The same opcode advances `D+0x128` (move 1..18), flips the phase to 2 after move 18, and zeroes `D+0x134/0x135` (the once-per-move flags) with one `strh`.
- Opcode 2 deals the next hand. It clears the hand/used masks and sets `score = L + R`, but it does not touch `D+0x118`, `D+0x11a` or `D+0x11c`.

### 3.3 The 9-bonus hook

Opcode 5 is the endgame. With phase 2 and `D+0x120 == 18` it builds

```
tag 00 || token(32) || bonus sum u16 || bonus count byte || step u16
```

and HMACs it with `D[0..0x20]`. The tag is `0x0a` if `D+0x11c == 9`, otherwise `0x08`.

`D+0x11c` is the bonus count and nothing resets it, so the intended run has to bank exactly 9 bonuses across the 18 moves. That is the constraint that collapses the game. The three hands have 30, 40 and 70 valid domino trails (order + which end each tile goes on), so 84,000 combinations in total. Scoring every one of them with the real rules (`score` starts at `L+R` per hand, `+= d1+d2` per placement, bonus when `score % 5 == 0` and `score > 4`):

![bonus distribution](assets/02-bonus-dist.png)

84,000 combinations, and exactly one reaches 9 bonuses: 3 per hand. Each hand has a single 3-bonus trail, so the path is forced.

![trail](assets/01-hands.png)

![score path](assets/03-score-path.png)

The forced trail:

| move | end | tile | call | score |
|---|---|---|---|---|
| H1 1 | r | 10 | 0 | 7 |
| H1 2 | r | 03 | 2 | 10 |
| H1 3 | l | 50 | 3 | 15 |
| H1 4 | l | 02 | 0 | 17 |
| H1 5 | l | 26 | 5 | 25 |
| H1 6 | l | 66 | 0 | 37 |
| H2 1 | r | 13 | 0 | 7 |
| H2 2 | r | 35 | 3 | 15 |
| H2 3 | l | 24 | 0 | 21 |
| H2 4 | l | 40 | 5 | 25 |
| H2 5 | l | 00 | 5 | 25 |
| H2 6 | r | 51 | 0 | 31 |
| H3 1 | r | 02 | 1 | 5 |
| H3 2 | r | 21 | 0 | 8 |
| H3 3 | r | 11 | 2 | 10 |
| H3 4 | r | 14 | 3 | 15 |
| H3 5 | l | 36 | 0 | 24 |
| H3 6 | l | 61 | 0 | 31 |

Calls on the 9 non-bonus moves bank nothing; I sent `0` there, and the 9 bonus calls are `score // 5`.

### 3.4 The mock channel and the final check

Per move the inner also talks to an in-binary C++ channel object (created with id `0x40c`). It sends `msg 0x21 0x00 || S+0x1da` (the outer's opcode 3 token), writes two 32-byte values (`S+0x1ba`, `S+0x1fa`) and reads a `0x2c`-byte reply; `reply[0:32]` becomes the next `S+0x1fa`. The "server" is simulated inside the inner binary (a C++ mock channel with its own cipher setup), so the whole exchange is local and deterministic.

Final stage `0x405ea0`: needs `S+0x2ec == 18`, sends trap opcode 5 to get the outer's tag `0x0a` token, then `0x4066f0` sends `msg 0x34 0x00 || token` with `S+0x2ca` and `S+0x1fa`, reads the `0x2c` reply, and `0x4064f0` AES-256-CBC decrypts `0x32` zero bytes with key `reply[0:32]` and IV `00 00 00 00 || reply[32:44]`. The result is XORed with rodata `0x698318` and hashed with SHA-256; the first 8 bytes must equal `0e2209cebc11b857`. On match it prints `checksum ok` and the `0x32`-byte buffer.

## 4. Solve run

`solve.py` enumerates the trails with `bonus_stats.py`, picks the unique 9-bonus combination, builds the input stream (`5245`, then `end`, `d1d2`, `call` for each move) and plays it in the Unicorn emulator `emu.py`. The run takes about 20 to 40 seconds and prints the trail plus the flag.

```console
┌──(zham㉿kali)-[~/BackdoorCTF-2026/fun-n-games]
└─$ python3 solve.py
unique 9-bonus trail:
  move  1: end=r tile=10 call=0
  move  2: end=r tile=03 call=2  <-- bonus
  ...
  move 18: end=l tile=61 call=0
flag{j1t_d3t0ur_m4st3rm1nd_d0m1n0_st4t3_4l1gnm3nt}
final state: ('exit', 0)
FLAG: flag{j1t_d3t0ur_m4st3rm1nd_d0m1n0_st4t3_4l1gnm3nt}
```

![solve](assets/08-solve.png)

Bonus stats output:

![bonus stats](assets/07-bonus.png)

## 5. Flag

```
flag{j1t_d3t0ur_m4st3rm1nd_d0m1n0_st4t3_4l1gnm3nt}
```

Solver: `solve.py` (trail search + emulator run). Helpers: `bonus_stats.py` (hands, trails, bonus model), `emu.py` (Unicorn emulator for the outer and inner), `get_hands.py` (dumps the dealt hands), `make_figs.py`, `make_shots.py`. Working notes are in `notes.md`.

## 6. Notes / what I learned

- The ptrace parent/child split looks scary but is just a wall: emulate both, trap on `brk #0`, and the "game master" turns into readable state.
- The actual puzzle was the score arithmetic, not the VM. Once the 9-bonus requirement showed up in opcode 5, 84,000 trails collapsed to one.
- The mock channel is fully local, so the final "AES decrypt of zeros" is deterministic from the game state and the 8-byte SHA-256 check is the only oracle needed.
