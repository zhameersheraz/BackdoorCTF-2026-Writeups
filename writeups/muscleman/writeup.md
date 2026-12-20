# Muscleman - BackdoorCTF 2026

| Player | Team | Division | Category |
|---|---|---|---|
| zham | 0xZen | Open | Pwn |

**Flag:** `flag{evenintheeraofdoomfsopisjustsoso..}`

---

## 1. What we got

> See idk what i write but someone with musl knows!

`handout.zip` has `public/chall` (20 KB) and `public/libc.so` (3.6 MB). Service: `nc 136.71.32.116 6028`.

The description is the hint: musl, not glibc. The supplied libc is musl.

---

## 2. Recon

`unzip -l` shows only `public/chall` and `public/libc.so`. `chall` is a 64-bit PIE with Full RELRO, stack canary, NX, and it is not stripped; debug info is still attached. Symbols of interest: `religious_buffering` at `0x1199` and `main` at `0x11fe`. `religious_buffering` is just `setvbuf(stdin/stdout/stderr, NULL, _IONBF, 0)`; the name is a red herring.

The binary has copy relocations for `stdout`, `stdin`, and `stderr` (`0x3da0`, `0x3da8`, `0x3db0`).

![recon](assets/01-recon.png)

---

## 3. The bug: 256 bytes into musl's `stderr`

`main` is short. It prints `puts` with `printf("%p", puts)` (a free libc leak), reads into a 4 KB stack buffer with `fgets(buf, 0xff, stdin)`, then does `memcpy(stderr, buf, 0x100)`:

```asm
123e: mov  rax, qword ptr [rip + 0x2d8b]   ; GOT entry for puts
1257: call printf                          ; printf("%p", puts) -> libc leak
126a: mov  esi, 0xff
1272: call fgets                           ; fgets(buf, 0xff, stdin)
1277: mov  rax, qword ptr [rip + 0x2b32]   ; stderr (FILE *)
1285: mov  edx, 0x100
1290: call memcpy                          ; memcpy(stderr, buf, 0x100)
```

The leak gives `libc_base = leak - 0x570cd`. Because of the `stderr` copy relocation, `[0x3db0]` in the main binary holds the pointer to musl's `__stderr_FILE` at `libc + 0xa60e0`. The `memcpy` overwrites the `FILE` struct itself, not the pointer variable.

`fgets` reads at most 254 bytes plus a NUL at `buf[254]`; `memcpy` copies 256. Every field needed is in the first `0x90` bytes, so the payload is 152 bytes. `fgets` also stops at `0x0a`, so the solver reconnects if any address byte is a newline.

![main](assets/02-main.png)

---

## 4. Fake `FILE` for `close_file`

The supplied libc has debug info, so the `_IO_FILE` layout comes straight from DWARF: size 232, `flags` at `0x00`, `rpos` at `0x08`, `rend` at `0x10`, `wpos` at `0x28`, `wbase` at `0x38`, `write` at `0x48`, `seek` at `0x50`, and `lock` at `0x8c`.

After `main` returns, `exit()` calls `__stdio_exit()`. The open-file list is empty (no `fopen`), so it closes `__stdin_used`, `__stdout_used`, and finally `__stderr_used`. `close_file(FILE *f)` does three things:

- if `f->lock >= 0`, it calls `__lockfile(f)`
- if `f->wpos != f->wbase`, it calls `f->write(f, 0, 0)` via `[f + 0x48]`
- if `f->rpos != f->rend`, it tail-jumps to `f->seek(f, f->rpos - f->rend, 1)` via `[f + 0x50]`

Fake `stderr` layout:

| Offset | Field | Value | Why |
|---|---|---|---|
| `0x00` | `flags` + padding | `"/bin/sh\0"` | the `FILE *` itself is the command string |
| `0x08` | `rpos` | `0` | equal to `rend`, skip `seek` |
| `0x10` | `rend` | `0` | |
| `0x28` | `wpos` | `1` | different from `wbase`, force the `write` call |
| `0x38` | `wbase` | `0` | |
| `0x48` | `write` | `system` | called as `write(f, 0, 0)` |
| `0x50` | `seek` | `0` | not reached when `rpos == rend` |
| `0x8c` | `lock` | `-1` | `jns` not taken, skip `__lockfile` |

Then `close_file(stderr)` runs `system(stderr, 0, 0)` with `/bin/sh\0` at `stderr`. Extra arguments are ignored and the shell is on fd 0/1/2.

![FILE map](assets/06-filemap.png)

![exit flow](assets/07-exitflow.png)

![FILE layout](assets/03-file.png)

![exit path](assets/04-exit.png)

---

## 5. Solve run

`solve.py` connects, parses the `%p` leak, builds the 152-byte fake `FILE` with `system = base + 0x4955a`, sends it, then runs `id`, `pwd`, `ls -la`, and `cat flag.txt` through the shell.

![solve](assets/05-solve.png)

---

## 6. Flag

```
flag{evenintheeraofdoomfsopisjustsoso..}
```

Solver: `solve.py` (attached), one connection normally, reconnects only if a payload address contains `0x0a`. Static analysis scripts: `analyze.py`, `exitpath.py`. Working notes are in `notes.md`.

---

## 7. Notes / what I learned

- The bug is a 256-byte `memcpy(stderr, buf, 0x100)` into musl's `FILE`. The `%p` leak of `puts` gives the libc base, and `close_file` calls `f->write(f, 0, 0)` when `wpos != wbase`.
- A fake `FILE` starting with `/bin/sh\0`, `wpos=1`, `wbase=0`, `write=system`, `lock=-1` makes `exit()` run `system("/bin/sh")`. No heap grooming and no ROP.
- `fgets` stops at a newline byte in the payload, so reconnect if the computed `system` address contains `0x0a`.
