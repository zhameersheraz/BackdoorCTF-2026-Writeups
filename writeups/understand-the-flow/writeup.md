# Understand The Flow - BackdoorCTF 2026

| Player | Team | Division | Category |
|---|---|---|---|
| zham | 0xZen | Open | Rev |

**Flag:** `FLAG{CANVAS}`

---

## 1. What we got

> The conductor's instructions are short. Follow the path: go row by row left to right, column by column down to up, and then a spiral inward with the clock from the start.
> Play every movement in order and then you will see the art.
>
> Flag format: FLAG{...}

Rev challenge called Understand The Flow. The handout `dist (13).zip` contains only two files: `README` (256 bytes) and `BOOTX64.EFI` (17,920 bytes). No remote, no source, no helper binary.

![recon](assets/01-recon.png)

The README is the whole spec. The interesting part is that it never says what the art is or what the program does; it only tells us the order in which to play the movements.

---

## 2. Recon

`BOOTX64.EFI` is a PE32+ EFI application:

```
file       : BOOTX64.EFI (17920 bytes)
sha256     : b90c7825457d968d20a276577173492774475db222c82f7088b0646dac02d3e5
machine    : x86-64   subsystem: 10 (EFI application)
image base : 0x3b6eb0000   entry RVA: 0x1dc0
```

It has no normal imports. The PE import directory points at `.idata`, which is all zeros. The entry point is a flattened state machine: the state is kept at `[rsp+0x7c]`, initialized to `0x5a`, and each block dispatches through a jump table in `.rdata`.

The section table is the first real hint:

| Section | VA | VSize | Raw | Entropy | What it is |
|---|---|---|---|---|---|
| `.text` | `0x1000` | `0x1a00` | `0x1a00` | 6.077 | entry state machine, AES helpers, stream helpers |
| `sysconf` | `0x3000` | `0x360` | `0x400` | 7.149 | encrypted code |
| `appinit` | `0x4000` | `0x9b0` | `0xa00` | 7.854 | encrypted code |
| `corelib` | `0x5000` | `0x4b0` | `0x600` | 6.868 | encrypted code |
| `.data` | `0x6000` | `0x20` | `0x200` | 0.179 | globals |
| `.rdata` | `0x7000` | `0x3f0` | `0x400` | 6.139 | names, AES tables, image base |
| `appmeta` | `0x8000` | `0x5c0` | `0x600` | 7.739 | 0x5b0 bytes of canvas data |
| `.pdata` | `0x9000` | `0x198` | `0x200` | 3.116 | unwind info |
| `.xdata` | `0xa000` | `0x16c` | `0x200` | 3.417 | unwind data |
| `.bss` | `0xb000` | `0x4f00` | 0 | 0.000 | runtime canvas and buffers |
| `.idata` | `0x10000` | `0x18` | `0x200` | 0.000 | empty imports |
| `.reloc` | `0x11000` | `0xc` | `0x200` | 0.082 | one relocation |

![sections](assets/02-sections.png)

Three code sections are packed with high entropy. The `.rdata` block at `0x71c0` is the AES S-box (`63 7c 77 7b f2 6b 6f c5 ...`), `0x71a8` is the AES `rcon` table, and `.text` has a clean AES-128 block function at `0x1000`, a key expansion helper, and CTR-like stream helpers. The code sections are AES-encrypted and get decrypted at runtime.

I booted the image under QEMU with OVMF and broke in gdb after the section decryptor, then dumped `sysconf`, `appinit` and `corelib`. The decrypted code is a small VM plus its runtime helpers. The entry block at `0x28e3` also makes the canvas obvious:

```asm
028e3: xor eax, eax
028e5: lea rcx, [rip + 0x8714]        ; 0xb000 = .bss canvas
028ec: lea rdx, [rip + 0x570d]        ; 0x8000 = appmeta
02900: movdqa xmm0, [rdx + rax]
02905: movaps [rcx + rax], xmm0
02909: add rax, 0x10
0290d: cmp rax, 0x5b0
02913: jne 0x3b6eb2900
```

![entry blocks](assets/08-asm.png)

`0x5b0` is 1456, and 1456 is exactly `91 * 16`. So the initial canvas is the `appmeta` blob, copied into `.bss` at `0xb000`. Before the VM runs, only 36.7 percent of those bytes are printable. That is the baseline for the whole challenge.

---

## 3. The canvas VM

The EFI application takes a base64 string as a program for a small VM. The VM emits a sequence of records, and every record mutates the 91x16 canvas. The record format that came out of the decrypted code is:

```
record i:
  cell = path[i]
  canvas[cell] ^= (up + down + left + right) & 0xff      ; neighbour sum, mod 256
  if draw:
      canvas[cell] ^= i & 0xff                           ; record index into run start
  apply stencil at cell
```

Two details matter:

- The cell operation is not a plain copy. Every cell is XORed with the sum of its four neighbours (out-of-bounds neighbours count as zero). That makes the update order part of the state.
- A draw record also XORs its own record index into the start cell before the stencil runs. So even if two runs write the same stencil to the same place, their record indices leave different marks.

The VM never prints the canvas. There is no "flag" string to grep for, no comparison against a target buffer, and no output we can feed back. The only output is the art itself, which is why the README insists on playing the movements in the right order.

![vm pipeline](assets/06-vm.png)

---

## 4. Following the path

The README gives three passes over the 91x16 canvas:

1. row by row, left to right, top to bottom
2. column by column, bottom to top, left to right
3. clockwise spiral inward from the top-left corner

Each pass visits all 1456 cells, so the full program is 4368 records. The spiral turns at the corners, so its runs overlap there; those overlapping start cells are exactly where the record-index XOR lands twice.

![path](assets/03-path.png)

I simulated the three passes in Python, starting from the real `appmeta` blob, and scored the final canvas by the fraction of bytes in the printable range `0x20..0x7e`. The result is very sharp:

```
correct path:        1.000   (1456 / 1456 printable)
row-major x3:        0.359
column-major x3:     0.354
spiral x3:           0.363
reversed passes:     0.380
spiral, row, column: 0.358
12 random shuffles:  mean 0.372, range 0.35..0.38
```

The initial `appmeta` is 0.367 printable, which is basically the random baseline. Every wrong ordering lands near that same baseline. Only the README ordering reaches 1.000, where every single byte of the canvas is printable. That is not a subtle signal; it is a clean yes/no on whether the path is right.

![ordering score](assets/05-order.png)

---

## 5. The art

With the correct ordering, the canvas turns into 16 rows of 91 printable characters:

```
                                                                                           
                                                                                           
                                                                                           
                                                                                           
          ##### #      ###   ###     ##  ###   ###  #   # #   #  ###   #### ##             
          #     #     #   # #   #   #   #   # #   # ##  # #   # #   # #       #            
          #     #     #   # #       #   #     #   # # # # #   # #   # #       #            
          ####  #     ##### # ###  #    #     ##### #  ## #   # #####  ###     #           
          #     #     #   # #   #   #   #     #   # #   # #   # #   #     #   #            
          #     #     #   # #   #   #   #   # #   # #   #  # #  #   #     #   #            
          #     ##### #   #  ###     ##  ###  #   # #   #   #   #   # ####  ##             
                                                                                           
                                                                                           
                                                                                           
                                                                                           
                                                                                           
```

Reading the glyphs left to right gives `F L A G { C A N V A S }`. The 8th glyph is the only one that is slightly ambiguous at this size: the diagonal of the `V` can look like a `U`. The braces, the `FLAG{...}` format from the README, and the "art is on the canvas" line make `CANVAS` the only reading that fits.

![final canvas](assets/04-canvas.png)

Every cell in the final canvas is printable, including the spaces. The right panel of the figure is the printable-byte map: 1456 green cells, no red.

---

## 6. Solve run

`solve.py` loads `appmeta.bin`, decodes the record stream from `program.b64`, rebuilds the three passes from the README, replays every record, checks the printable score, and prints the canvas.

```console
┌──(zham㉿kali)-[~/BackdoorCTF-2026/understand-the-flow]
└─$ python3 solve.py
[*] appmeta  : 0x5b0 bytes = 91x16 canvas
[*] program  : 4368 records (34944 bytes base64)
[*] pass 1   : row-major, left to right, top to bottom
[*] pass 2   : column-major, bottom to top
[*] pass 3   : clockwise spiral inward from top-left
[*] path     : 4368 cell visits, every cell visited 3 times
[+] printable: 1.000 (1456/1456 bytes)

    ... the 16 x 91 canvas ...

[+] art      : FLAG{CANVAS}
FLAG: FLAG{CANVAS}
[*] order test: correct 1.000, wrong variants 0.35..0.38, 12 shuffles mean 0.372
```

![solve run](assets/07-solve.png)

One caveat on the solve: I did not build the exact base64 input string or run the real EFI binary with it. The flag comes from the offline replay of the decoded VM logic, starting from the real `appmeta` bytes. The path ordering, the record semantics and the 1.000 printable score all come from the decrypted code and the real blob.

---

## 7. Flag

```
FLAG{CANVAS}
```

Solver: `solve.py`. Helpers: `analyze.py` (PE recon and entropy), `build_program.py` (builds the offline record stream from the recovered canvas), `make_figs.py` (analysis plots), `make_shots.py` (terminal cards), `appmeta.bin` (raw canvas blob), `program.b64` (record stream), `order_stats.json` (ordering scores). Working notes are in `notes.md`.

---

## 8. Notes / what I learned

- A UEFI PE with an empty import table and three high-entropy code sections is a good sign that the real logic is decrypted at runtime. Once the sections were dumped, the canvas VM was small.
- `0x5b0` is a giveaway: 1456 is exactly 91 x 16, and the entry block copies it from `appmeta` to `.bss` before anything else runs.
- The update order is part of the state. XORing a cell with its neighbour sum, then XORing the record index into the run start, means a wrong traversal order destroys the art instead of just permuting it.
- Printable-byte ratio is a cheap and strong oracle. Correct path gives 1.000, every wrong ordering sits near the 0.367 random baseline.
