# Chronicle - BackdoorCTF 2026

| Player | Team | Division | Category |
|---|---|---|---|
| zham | 0xZen | Open | Pwn |

**Flag:** `flag{you_think_im_crazy_the_way_ive_been_cooking_this}`

---

## 1. What we got

> something something idk

`public (1).zip` has `challenge` (30 KB), `run.sh`, and `lib/` with `libc.so.6`, `libm.so.6`, `ld-linux-x86-64.so.2`, and `libscudo.so`. Service: `nc 136.71.32.116 6025`.

`run.sh` launches the binary with the bundled loader and `LD_PRELOAD=lib/libscudo.so`, plus `SCUDO_OPTIONS='release_to_os_interval_ms=-1:allocation_ring_buffer_size=0'`. So the heap is Scudo, not glibc malloc, and the binary is a small command console built around drafts, a journal, a room, and a display.

---

## 2. Recon

64-bit PIE, Full RELRO, stack canary, NX, not stripped, no debug info. All the globals have real symbol names, which makes reading the state layout easy:

| Symbol | Address | What it is |
|---|---|---|
| `drafts` | `0x9010` | array of 0x18-byte entries: ptr, size, active, is_journal |
| `draft_count` | `0x9008` | number of entries, max 0x80 |
| `bundle` | `0x9c10` | 0x800-byte upload buffer |
| `dossier` | `0xa418` | global pointer to the journal object |
| `board_state` | `0xb000` | 0x1050-byte display state |
| `workroom` | `0xc050` | room pointer |
| `compositor` | `0xc058` | display pointer |

The console has `draft add/close`, `edit`, `read`, `upload`, `apply`, `show`, `room`, `journal`, `display`, `info`. `journal add` allocates a 0x80 chunk with header `"JRNL"`, stores it in `drafts[]` with `is_journal=1`, and sets the global `dossier`. `display add` allocates a 0x100 chunk with header `"PANEL"` and stores `render_entry` (`0x1210`) at offset `0x18`. `show` calls `[board_state+0x40](0, 0, [board_state+0x48])`.

![recon](assets/01-recon.png)

---

## 3. The bug: freed journal chunk, dangling global pointer

`draft close <id>` goes through `draft_shelve`, which does `free(ptr)` and sets the entry's `active` byte to 0, but leaves the pointer in `drafts[]`:

```asm
1d25: mov rax, qword ptr [rbp - 0x10]
1d29: mov rdi, qword ptr [rax]
1d2c: call free
1d31: mov rax, qword ptr [rbp - 0x10]
1d35: mov dword ptr [rax + 0x10], 0
```

`draft close` never checks `is_journal`. The journal entry sits in the same `drafts[]` array as normal drafts, so closing the journal index frees its 0x80 chunk while the global `dossier` at `0xa418` still points to it. `read` uses `find_any`, which only checks that the pointer is non-null, so the freed chunk is also readable with a negative offset.

![uaf](assets/02-uaf.png)

---

## 4. PIE leak from the display chunk

Scudo reuses freed chunks in LIFO order. `display add` allocates a 0x100 chunk, `display close` frees it, and `draft add 256` gets the same chunk back. Draft allocation does not zero the memory, so `read 0 0 256` returns the old `"PANEL"` struct with `render_entry` still at offset `0x18`:

```
0000: 50414e454c0000000000000000000000  PANEL...........
0010: 0000000000000000109232b4f17a0000  ..........2....z
0040: 17000000000000006f66666c696e6520  ........offline
0050: 646973706c6179000000000000000000  display.........
```

`render_entry` is `0x1210`, so `pie = leak - 0x1210`.

![heap reuse](assets/06-heap.png)

![leak](assets/03-leak.png)

---

## 5. Fake dossier, `board_state` write, SROP

The journal chunk is 0x80 bytes, the same size class as `draft add 128`. Sequence:

1. `journal add`, note the index `j`.
2. `draft close j` frees the journal chunk, global `dossier` still points to it.
3. `draft add 128` reclaims it, index `d`.
4. `edit d 0 128` writes a forged dossier struct into it.

`apply <len>` calls `entry_check` on the global `dossier`, then reads `len` bytes from stdin into `dossier->buf`. The check requires:

| Field | Offset | Value |
|---|---|---|
| magic | `0x00` | `"JRNL"` (`0x4c4e524a`) |
| buf | `0x10` | pointer inside `board_state` |
| len | `0x18` | non-zero, `<= cap` |
| cap | `0x20` | `<= 0x800` |
| marker | `0x48` | `0x33` |

and `buf >= board_state`, `buf + len <= board_state + 0x1050`. I point `buf` at `board_state` itself and set `len = cap = 0x800`, so one `apply 2048` overwrites the whole front of `board_state`, including the `show` function pointer at `+0x40` and its argument at `+0x48`.

For code execution the binary has three tiny gadgets at the end of `.text`: `pop rax; ret` at `0x30b0`, `syscall; ret` at `0x30c0`, and `mov rsp, rdx; ret` at `0x30d0`. `show` calls the pointer with `rdi = rsi = 0` and `rdx = [board_state+0x48]`, so:

- `board_state+0x40` = `pie + 0x30d0` (stack pivot, `rdx` becomes the new stack)
- `board_state+0x48` = `pie + 0xb100` (address of the chain)
- at `0xb100`: `pop rax; 15; syscall`, followed by a `SigreturnFrame` with `rax=59`, `rdi="/bin/sh"`, `rsi=argv`, `rdx=0`, `rip=syscall`
- `show` pivots to `0xb100`, triggers `rt_sigreturn`, and `execve("/bin/sh", argv, NULL)` runs.

![srop chain](assets/07-srop.png)

![fake dossier](assets/04-fake.png)

---

## 6. Solve run

`solve.py` leaks the PIE base from the display chunk, forges the dossier on the freed journal chunk, applies the 0x800-byte payload to `board_state`, then sends `show` and runs `id` and `cat flag.txt` through the shell.

![solve](assets/05-solve.png)

---

## 7. Flag

```
flag{you_think_im_crazy_the_way_ive_been_cooking_this}
```

Solver: `solve.py` (attached), one connection, no retries. Helper scripts: `analyze.py`, `probe_leak.py`, `probe_write5.py`. Working notes are in `notes.md`.

---

## 8. Notes / what I learned

- `draft close` on a journal frees the chunk but leaves the global `dossier` pointer dangling. A same-size `draft add` reclaims it, so `draft edit` can write a fake `JRNL` header and `apply` gives an 0x800-byte write over `board_state`.
- The display close, then `draft add 256`, reclaim leaks `render_entry` at offset 0x18 for the PIE base.
- `show` loads its function pointer and third argument from `board_state+0x40` and `+0x48`, so `mov rsp, rdx; ret` pivots straight onto the `rt_sigreturn` chain at `board_state+0x100`. The binary is IBT-only with no SHSTK, so a ret-based pivot works.
