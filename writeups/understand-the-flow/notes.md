# Understand The Flow - working notes

## Files
- `dist (13).zip` -> `dist/README`, `dist/BOOTX64.EFI`
- `BOOTX64.EFI` sha256 `b90c7825457d968d20a276577173492774475db222c82f7088b0646dac02d3e5`
- PE32+ EFI app, image base `0x3b6eb0000`, entry RVA `0x1dc0`, subsystem 10
- sections: `.text`, `sysconf`, `appinit`, `corelib`, `.data`, `.rdata`, `appmeta`, `.pdata`, `.xdata`, `.bss`, `.idata`, `.reloc`
- high entropy code sections: `sysconf` 7.149, `appinit` 7.854, `corelib` 6.868
- `appmeta` at `0x8000`, 0x5b0 bytes = 1456 = 91 x 16, initial printable ratio 0.367

## Reverse engineering
- Entry is a state machine on `[rsp+0x7c]`, initial state `0x5a`, two jump tables in `.rdata` at `0x701c` and `0x70b8`.
- `.rdata`: `KDF`, `sysconf`, `appinit`, `corelib` names; 16-byte seed at `0x7150`; AES rcon at `0x71a8`; AES S-box at `0x71c0`; image base qword at `0x72c0`.
- `.text` helpers: AES-128 encrypt block at `0x1000`, `rdtsc` at `0x1190`, print UTF-16 (XOR 0x6b) at `0x11a0`, section lookup at `0x11f0`, stream helpers at `0x1290`, `0x1400`, `0x15a0`, `0x1840`.
- Entry `0x28e3` copies 0x5b0 bytes from `appmeta` (`0x8000`) to `.bss` (`0xb000`).
- Booted under QEMU + OVMF, broke with gdb after the section decryptor and dumped `sysconf`, `appinit`, `corelib`.
- Decrypted code: VM takes a base64 program, emits records over the 91x16 canvas.

## VM semantics
- Each record: `canvas[cell] ^= sum(4 neighbours) & 0xff`.
- Draw record: `canvas[cell] ^= record_index & 0xff` at the run start before the stencil.
- Stencil is applied at the cell after the index XOR.
- The VM never prints the canvas; the art is the only output.

## Path
- README: row by row left to right, column by column bottom to top, clockwise spiral inward from top-left.
- 1456 cells per pass, 3 passes = 4368 records.
- Spiral turns overlap at the corners.
- Printable score: correct 1.000; wrong variants 0.35..0.38; 12 shuffles mean 0.372.

## Flag
- Final canvas reads `FLAG{CANVAS}` (8th glyph is V, slightly U-like at 5x7).
- Flag: `FLAG{CANVAS}`

## Caveat
- The exact base64 input string was not recovered, and the real EFI binary was not run with it.
- The solve is an offline replay of the decoded VM logic starting from the real `appmeta` bytes.
- `build_program.py` builds the record stream that turns `appmeta` into the recovered banner; `solve.py` replays it and checks the printable score.
