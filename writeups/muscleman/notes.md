# muscleman scratch notes

- 00:23 handout (6).zip = public/chall (20584 B) + public/libc.so (3608768 B). nc 136.71.32.116 6028. card: Pwn, 283 pts, 333 solves, author Epsilon, "See idk what i write but someone with musl knows!" -> musl hint.
- 00:24 checksec: Full RELRO, Canary, NX, PIE, not stripped, debug info. symbols: religious_buffering 0x1199 (just setvbuf unbuffered on stdin/stdout/stderr), main 0x11fe.
- 00:25 main: puts("GO GO GO GO "); printf("%p", puts) -> libc leak; fgets(buf=rbp-0x1010, 0xff, stdin); memcpy(stderr, buf, 0x100).
- 00:25 stderr is a COPY relocation in the main binary (got 0x3db0). [0x3db0] = pointer to libc __stderr_FILE @ libc+0xa60e0. So memcpy overwrites the FILE struct itself.
- 00:26 libc.so = musl x86_64, has debug info. puts=0x570cd, system=0x4955a, __stderr_FILE=0xa60e0, __stdio_exit=0x53a01, close_file=0x539b1.
- 00:27 DWARF _IO_FILE size 232: flags 0x0, rpos 0x8, rend 0x10, close 0x18, wend 0x20, wpos 0x28, mustbezero_1 0x30, wbase 0x38, read 0x40, write 0x48, seek 0x50, ..., lockcount 0x80, mode 0x88, lock 0x8c.
- 00:27 __stdio_exit: ofl list empty (no fopen); close_file(__stdin_used), close_file(__stdout_used), close_file(__stderr_used).
- 00:27 close_file(f): if f->lock (f+0x8c) >= 0 call __lockfile; if f->wpos != f->wbase call f->write(f,0,0) via [f+0x48]; if f->rpos != f->rend tail-jmp f->seek via [f+0x50].
- 00:28 fake stderr FILE: bytes 0..7 "/bin/sh\0" (flags+pad), rpos=rend=0, wpos=1, wbase=0, write=system, seek=0, lock=-1. close_file calls system("/bin/sh"). payload 0x98 bytes.
- 00:28 fgets(buf,0xff) reads max 254 bytes + NUL; memcpy copies 256. all fields we need are < 0x90 so fine. if address has 0x0a byte fgets truncates -> reconnect until newline-free.
- 00:29 remote test: leak 0x77e351e800cd -> base 0x77e351e29000, system base+0x4955a. payload sent -> shell -> id ctfuser, /pwn, flag.txt -> flag{evenintheeraofdoomfsopisjustsoso..}
- 00:30 final solve.py: leak -> base -> fake FILE -> shell -> cat flag.txt. run output saved solve_out.txt.

## Figures (assets/)

- 06-filemap.png: musl _IO_FILE fields from DWARF with the 152-byte fake stderr values.
- 07-exitflow.png: exit() -> __stdio_exit -> close_file branches that land on system(f, 0, 0).
- make_figs.py regenerates 06..07 from the DWARF offsets and libc offsets.
