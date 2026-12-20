# Fun n Games - working notes

Challenge: BackdoorCTF 2026, Rev, 304 pts, author m3rcer.
Attachment: `challenge` (AArch64 static ELF, 8,145,544 bytes,
sha256 `5c1a96e2b78a671252ab4b9cf1a9ac2333955f2a6bb20e84783dfcda3767e0b0`).
Flag: `flag{j1t_d3t0ur_m4st3rm1nd_d0m1n0_st4t3_4l1gnm3nt}`

## Outer ELF

- Static AArch64 ELF, entry 0x401d40, main 0x4016c0.
- HKDF-SHA256(ikm = rodata 0x693fa0, salt = none, info = b"a\x00") gives a 32-byte key.
- AES-256-CBC decrypt of rodata 0x6940c0 (0x3e4a90 bytes) with IV 0x693f90 gives `inner.elf`
  (4,082,304 bytes). SHA-256 must equal rodata 0x694090
  (`c6ef5016c2f40f291586a383d311cfd98128ea6865ab2f5cb5e3340f1b9086a3`). `decrypt_inner.py`.
- Inner is written into a memfd, then `0x402950(fd)` forks, the child does
  PTRACE_TRACEME + execveat(memfd, AT_EMPTY_PATH), and the parent acts as ptrace driver.
- Emulator: `emu.py` (Unicorn AArch64 user-mode) implements fork/clone, execveat from memfd,
  wait4, ptrace PEEK/POKE/GETREGSET/SETREGSET and the brk #0 traps. Runs the whole game.

## Trap protocol

- Inner raises brk #0 with x0 pointing to a 0x60-byte state struct `6202PART`:
  tag "6202PART" at +0, opcode at +8, payload at +0x10, callback area later.
- Driver reads state with PTRACE_PEEKDATA, dispatches on opcode, POKEs a 32-byte response into
  the state (or the address given in the state) and answers the brk with w0 = 1.
- Opcodes: 1 Mastermind feedback, 2 deal hand, 3 finalize move, 4 CALL_1C / CALL_1D
  (selected by state+0x10 == 0x1c or 0x1d), 5 final check, 6 token table.

## Outer game state D (0x138 bytes)

| off | meaning |
|---|---|
| 0x80..84 | Mastermind digits (secret 5 2 4 5) |
| 0x84 | L (left end) |
| 0x85 | R (right end) |
| 0x86..92 | 6 dominoes as (a,b) pairs |
| 0x92..c3 | 49-byte in-hand bitmask, idx = min*7 + max |
| 0xc3..f4 | 49-byte used bitmask (the (L,R) pair is marked used at deal) |
| 0xf4 | score u16, set to L+R at deal, += d1+d2 on CALL_1C |
| 0xf6 | 32-byte rolling HMAC token |
| 0x116 | CALL_1C status (0 ok, 2 used, 3 not in hand, 0xff none) |
| 0x117 | call byte (last CALL_1D argument) |
| 0x118 | bonus sum u16 (accumulates score//5) |
| 0x11a | bonus flag for this move |
| 0x11c | bonus count u32 (never reset) |
| 0x120 | successful CALL_1C count (must be 18) |
| 0x124 | hand index (1..3) |
| 0x128 | move index (1..18, incremented by opcode 3) |
| 0x12c | step counter u16 (incremented by opcode 2, 3, CALL_1C, CALL_1D, opcode 5) |
| 0x130 | phase (1 playing, 2 after 18 moves, 3 final) |
| 0x134 | CALL_1C-used flag for this move |
| 0x135 | CALL_1D-used flag for this move |
| 0x136 | error flag |

- Opcode 2 (deal): hand = 14 bytes from HMAC(key, counter, handidx) over a shuffled 28-tile deck;
  clears 0x92..0xf4, marks the (L,R) pair used, score = L+R. Does NOT reset 0x118/0x11a/0x11c.
- CALL_1C (0x4034c0): needs no error, 0x134 == 0, hand >= 1, phase == 1; sets 0x134 = 1;
  clamps d1,d2 to 0xff; > 6 -> status 3; used -> 2; not in hand -> 3; else status 0, used = 1,
  0x120++, score += d1 + d2.
- CALL_1D (0x403ef0): if error, 0x135 already set, or 0x116 != 0 -> error (0x136 = 1).
  Else 0x117 = call, 0x135 = 1. Eligible iff score > 4 and (score * 0xcccd & 0xffff) <= 0x3333
  (that is score % 5 == 0). If eligible and call == score // 5: 0x118 += score//5, 0x11c++,
  0x11a = 1, else 0x11a = 0. Returns the first u16 of HMAC(msg 0x09 ...).
- Opcode 3 (finalize): checks cmd == D+0x128, hand >= 1, phase == 1, no error; builds
  `04 00 || token(32) || cmd || 0x116 || score u16 || 0x117 || 0x11a || 0x118 u16 || 0x12c u16`,
  HMAC key D[0..0x20] -> new token 0xf6; 0x128++ (> 18 -> phase = 2); 0x116 = -1, 0x11a = 0,
  0x134/0x135 zeroed with one strh.
- Opcode 5 (final): phase must be 2 and 0x120 == 18; tag = 0x0a iff 0x11c == 9 else 0x08;
  `tag 00 || token(32) || 0x118 u16 || 0x11c byte || 0x12c u16` -> HMAC key D[0..0x20] ->
  32-byte response handed to the inner.

## Hands (fixed by Mastermind 5245)

| hand | L | R | tiles |
|---|---|---|---|
| 1 | 5 | 1 | (0,2) (0,5) (0,3) (6,6) (2,6) (0,1) |
| 2 | 2 | 1 | (1,3) (2,4) (1,5) (0,0) (0,4) (3,5) |
| 3 | 3 | 0 | (0,2) (3,6) (1,6) (1,2) (1,4) (1,1) |

## Inner VM

- Per move the inner derives an opcode map: H2 = HMAC(S+0x88, 0x16 0x00),
  H3 = HMAC(H2, 0x17 0x00 cmd), then a Fisher-Yates shuffle of 0..255 (i = 255..1, bytes from
  SHA256(H3 || u32le ctr) read from index 31 down, j = byte % (i+1)); map is the inverse perm.
- Program at 0x697c88 (0x4a bytes, same for every move) decoded with that map:
  - if end != 0 use R else L; compare with d1; mismatch -> fail (out[5] = 1).
  - CALL_1C(d1,d2) -> out[5]; if nonzero accept with that status.
  - out[2] += d1+d2; new end = d2; out[6] = CALL_1D(call); accept.
- VM writes {status, out[0], out[1], out[2], out[6]} (u16 each) to sp+0xb0. S+0x2ec++ only when
  status == 0, and the final stage requires S+0x2ec == 18.
- Input order per move: `end (l/r)> ` ('l' = 0, 'r' = 1), `tile n/6> ` two digits d1d2,
  `call> ` decimal 0..99.

## Mock channel

- Inner creates a C++ channel object (id 0x40c) per move: sends msg 0x21 0x00 || S+0x1da (the
  outer opcode 3 token), writes S+0x1ba and S+0x1fa (32 bytes each), reads a 0x2c-byte reply.
- reply[0:32] becomes the next S+0x1fa. The reply is computed in-binary by the mock server
  (32-byte token + 12-byte nonce), so no real network is involved.

## Final stage (0x405ea0)

- Requires S+0x2ec == 18. Sends trap opcode 5, receives the outer token.
- 0x4066f0: msg 0x34 0x00 || outer token, writes S+0x2ca and S+0x1fa, reads 0x2c reply.
- 0x4064f0: AES-256-CBC decrypt of 0x32 zero bytes, key = reply[0:32],
  iv = 00 00 00 00 || reply[32:44].
- XOR with rodata 0x698318, SHA-256, first 8 bytes must equal `0e2209cebc11b857`; then prints
  "checksum ok" and the 0x32-byte flag.

## Trail search

- All valid trails: 30 * 40 * 70 = 84,000 combinations.
- Bonus counts over 84,000 combinations:
  0:3500 1:16050 2:26890 3:22267 4:10800 5:3551 6:796 7:131 8:14 9:1.
- Unique 9-bonus trail:
  - H1: r 10 / r 03 call 2 / l 50 call 3 / l 02 / l 26 call 5 / l 66
  - H2: r 13 / r 35 call 3 / l 24 / l 40 call 5 / l 00 call 5 / r 51
  - H3: r 02 call 1 / r 21 / r 11 call 2 / r 14 call 3 / l 36 / l 61
- Non-bonus moves: call = 0. First full run printed the flag and "checksum ok".

## Files

- `solve.py`: trail search + emulator run, prints FLAG.
- `bonus_stats.py`: hands, trail enumeration, bonus positions, distribution report.
- `emu.py`: Unicorn emulator for the outer + inner child.
- `get_hands.py`: dumps the dealt hands from the outer state.
- `make_figs.py`, `make_shots.py`: figures and terminal screenshots in `assets/`.

## Figures (assets/)

- `01-hands.png`: the three dealt hands and the unique 9-bonus domino trail (`make_figs.py`).
- `02-bonus-dist.png`: bonus-count distribution over all 84,000 valid trail combinations.
- `03-score-path.png`: score progression of the forced trail with the 9 bonus calls marked.
- `04-arch.png`: outer ptrace driver, inner VM game and mock channel overview.
- `05-recon.png`, `06-hands.png`, `07-bonus.png`, `08-solve.png`: terminal cards rendered from
  the real `recon_out.txt`, `hands_out.txt`, `bonus_out.txt` and `solve_out.txt` outputs.
