#!/usr/bin/env python3
"""Minimal AArch64 Linux user-mode emulator (unicorn) enough to run the
'Fun n Games' outer binary + its ptrace'd inner child."""
import struct, sys, os
from unicorn import *
from unicorn.arm64_const import *

PAGE = 0x1000
def aup(x): return (x + PAGE - 1) & ~(PAGE - 1)
def adn(x): return x & ~(PAGE - 1)

STACK_TOP = 0x7ff0000000
STACK_SIZE = 0x800000
MMAP_BASE = 0x1000000000

# aarch64 syscall numbers
SYS_ioctl=29; SYS_fcntl=25; SYS_openat=56; SYS_close=57; SYS_lseek=62
SYS_read=63; SYS_write=64; SYS_writev=66; SYS_readlinkat=78
SYS_newfstatat=79; SYS_fstat=80; SYS_exit=93; SYS_exit_group=94
SYS_set_tid_address=96; SYS_futex=98; SYS_set_robust_list=99
SYS_nanosleep=101; SYS_getitimer=102; SYS_setitimer=103
SYS_clock_gettime=113; SYS_ptrace=117; SYS_kill=129; SYS_tgkill=131
SYS_sigaltstack=132; SYS_rt_sigaction=134; SYS_rt_sigprocmask=135
SYS_getrlimit=163; SYS_uname=160; SYS_prctl=167; SYS_gettimeofday=169
SYS_getpid=172; SYS_getppid=173; SYS_getuid=174; SYS_geteuid=175
SYS_getgid=176; SYS_getegid=177; SYS_gettid=178; SYS_sysinfo=179
SYS_brk=214; SYS_munmap=215; SYS_clone=220; SYS_execve=221; SYS_mmap=222
SYS_mprotect=226; SYS_wait4=260; SYS_prlimit64=261; SYS_getrandom=278
SYS_memfd_create=279; SYS_execveat=281; SYS_statx=291; SYS_rseq=293
SYS_faccessat=48; SYS_faccessat2=439

class Stdin:
    def __init__(self, script=b''):
        self.script = bytearray(script)
        self.pos = 0
        self.eof = False
    def read(self, n):
        if self.pos >= len(self.script):
            self.eof = True
            return b''
        b = bytes(self.script[self.pos:self.pos+n])
        self.pos += len(b)
        return b
    def append(self, b):
        self.script += b
        self.eof = False

class Out:
    def __init__(self):
        self.buf = bytearray()
    def write(self, b):
        self.buf += b
        return len(b)

class MemFD:
    def __init__(self, name=''):
        self.data = bytearray()
        self.pos = 0
        self.name = name

class FileObj:
    def __init__(self, kind, obj=None, path=''):
        self.kind = kind  # stdin/out/memfd/file/null
        self.obj = obj
        self.path = path

def map_gaps(uc, mapped, start, end):
    """map [start,end) skipping already mapped intervals; update mapped list"""
    cur = start
    gaps = []
    for (ms, me) in sorted(mapped):
        if me <= cur: continue
        if ms >= end: break
        if ms > cur:
            gaps.append((cur, min(ms, end)))
        cur = max(cur, me)
        if cur >= end: break
    if cur < end:
        gaps.append((cur, end))
    for (s, e) in gaps:
        uc.mem_map(s, e - s)
        mapped.append((s, e))

def parse_elf(blob):
    e_entry = struct.unpack_from('<Q', blob, 0x18)[0]
    e_phoff = struct.unpack_from('<Q', blob, 0x20)[0]
    e_phentsize = struct.unpack_from('<H', blob, 0x36)[0]
    e_phnum = struct.unpack_from('<H', blob, 0x38)[0]
    segs = []
    phdr_vaddr = None
    for i in range(e_phnum):
        off = e_phoff + i*e_phentsize
        p_type, p_flags = struct.unpack_from('<II', blob, off)
        p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from('<QQQQQQ', blob, off+8)
        if p_type == 6:  # PT_PHDR
            phdr_vaddr = p_vaddr
        if p_type == 1:
            segs.append((p_vaddr, p_offset, p_filesz, p_memsz, p_flags))
    if phdr_vaddr is None and segs:
        # find segment containing e_phoff
        for (v, o, fs, ms, fl) in segs:
            if o <= e_phoff < o + fs:
                phdr_vaddr = v + (e_phoff - o)
                break
    return e_entry, segs, phdr_vaddr, e_phentsize, e_phnum

class Process:
    def __init__(self, pid, blob, argv, envp, fds, trace=False, exe_path='/tmp/challenge'):
        self.pid = pid
        self.fds = fds
        self.mapped = []
        self.traced = trace
        self.state = 'running'   # running, stopped, exited
        self.status = 0
        self.exitcode = None
        self.mmapped = MMAP_BASE
        self.pending = None
        self.pc = 0
        self.wait_status_ptr = 0
        self.load_image(blob, argv, envp, exe_path)

    def load_image(self, blob, argv, envp, exe_path):
        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        self.mapped = []
        self.blob = blob
        entry, segs, phdr, phent, phnum = parse_elf(blob)
        for (v, o, fs, ms, fl) in segs:
            start = adn(v); end = aup(v + ms)
            map_gaps(self.uc, self.mapped, start, end)
            self.uc.mem_write(v, blob[o:o+fs])
            if ms > fs:
                self.uc.mem_write(v+fs, b'\0'*(ms-fs))
        self.brk_start = max(aup(v+ms) for (v,o,fs,ms,fl) in segs)
        self.brk_cur = self.brk_start
        # stack
        map_gaps(self.uc, self.mapped, STACK_TOP - STACK_SIZE, STACK_TOP)
        self.setup_stack(argv, envp, entry, phdr, phent, phnum, exe_path)
        self.uc.reg_write(UC_ARM64_REG_PC, entry)
        self.pc = entry
        self.install_hooks()

    def setup_stack(self, argv, envp, entry, phdr, phent, phnum, exe_path):
        sp = STACK_TOP
        def push(b):
            nonlocal sp
            sp -= len(b)
            self.uc.mem_write(sp, b)
            return sp
        arg_ptrs = []
        for a in argv:
            arg_ptrs.append(push(a + b'\0'))
        env_ptrs = []
        for e in envp:
            env_ptrs.append(push(e + b'\0'))
        execfn = push(exe_path.encode() + b'\0')
        rand = push(bytes(range(16)))
        aux = [(3, phdr), (4, phent), (5, phnum), (6, 4096), (7, 0), (8, 0),
               (9, entry), (11, 1000), (12, 1000), (13, 1000), (14, 1000),
               (16, 3), (17, 100), (23, 0), (25, rand), (26, 0), (31, execfn), (0, 0)]
        words = [len(argv)] + arg_ptrs + [0] + env_ptrs + [0]
        for (k, v) in aux:
            words += [k, v]
        # sp must be 16-aligned at entry
        total = len(words) * 8
        sp = (sp - total) & ~0xf
        for i, w in enumerate(words):
            self.uc.mem_write(sp + i*8, struct.pack('<Q', w & 0xffffffffffffffff))
        self.uc.reg_write(UC_ARM64_REG_SP, sp)

    def install_hooks(self):
        def intr(uc, intno, user_data):
            pc = uc.reg_read(UC_ARM64_REG_PC)
            if intno == 2:
                self.pending = ('svc', pc)
                uc.emu_stop()
            elif intno == 7:
                # brk #0 -> unicorn leaves PC at the brk instruction itself
                self.brk_pc = pc
                self.pending = ('brk', pc)
                uc.emu_stop()
            else:
                self.pending = ('intr', intno, pc)
                uc.emu_stop()
        self.hook = self.uc.hook_add(UC_HOOK_INTR, intr)

    # ---- memory helpers
    def r64(self, addr): return struct.unpack('<Q', self.uc.mem_read(addr, 8))[0]
    def w64(self, addr, val): self.uc.mem_write(addr, struct.pack('<Q', val & 0xffffffffffffffff))
    def r32(self, addr): return struct.unpack('<I', self.uc.mem_read(addr, 4))[0]
    def w32(self, addr, val): self.uc.mem_write(addr, struct.pack('<I', val & 0xffffffff))
    def rstr(self, addr, maxlen=4096):
        out = bytearray()
        while len(out) < maxlen:
            b = self.uc.mem_read(addr + len(out), 1)[0]
            if b == 0: break
            out.append(b)
        return bytes(out)

    def getregs(self):
        regs = [self.uc.reg_read(UC_ARM64_REG_X0 + i) if False else 0 for i in range(31)]
        return regs

    def read_pt_regs(self):
        vals = []
        for i in range(31):
            vals.append(self.uc.reg_read(globals()['UC_ARM64_REG_X%d' % i]))
        sp = self.uc.reg_read(UC_ARM64_REG_SP)
        pc = self.uc.reg_read(UC_ARM64_REG_PC)
        pstate = self.uc.reg_read(UC_ARM64_REG_PSTATE)
        return vals, sp, pc, pstate

    def write_pt_regs(self, data):
        vals = struct.unpack_from('<31Q', data, 0)
        sp, pc, pstate = struct.unpack_from('<3Q', data, 31*8)
        for i, v in enumerate(vals):
            self.uc.reg_write(globals()['UC_ARM64_REG_X%d' % i], v)
        self.uc.reg_write(UC_ARM64_REG_SP, sp)
        self.uc.reg_write(UC_ARM64_REG_PC, pc)
        self.uc.reg_write(UC_ARM64_REG_PSTATE, pstate)
        self.pc = pc

    def get_pt_regs_bytes(self):
        vals, sp, pc, pstate = self.read_pt_regs()
        return struct.pack('<31Q3Q', *vals, sp, pc, pstate)

    def alloc_anon(self, size, hint=0):
        size = aup(max(size, 1))
        addr = self.mmapped
        self.mmapped += size + PAGE
        map_gaps(self.uc, self.mapped, addr, addr + size)
        return addr

    def grow_brk(self, newbrk):
        if newbrk > self.brk_cur:
            start = aup(self.brk_cur)
            end = aup(newbrk)
            if end > start:
                map_gaps(self.uc, self.mapped, start, end)
        self.brk_cur = newbrk

class Emu:
    def __init__(self, outer_blob, stdin_script=b'', trace=False):
        self.trace = trace
        self.stdin = Stdin(stdin_script)
        self.out = Out()
        self.err = Out()
        self.fds = {0: FileObj('stdin', self.stdin), 1: FileObj('out', self.out), 2: FileObj('out', self.err)}
        self.next_pid = 100
        self.procs = {}
        self.outer = Process(100, outer_blob, [b'./challenge'], [b'PATH=/usr/bin:/bin'], self.fds)
        self.procs[100] = self.outer
        self.next_pid = 101
        self.log = []
        self.log_pos = 0

    def alloc_fd(self, fobj):
        fd = 3
        while fd in self.fds: fd += 1
        self.fds[fd] = fobj
        return fd

    def fork(self, parent):
        pid = self.next_pid; self.next_pid += 1
        child = Process.__new__(Process)
        child.pid = pid
        child.fds = parent.fds  # shared file table objects
        child.traced = False
        child.state = 'running'
        child.status = 0
        child.exitcode = None
        child.mmapped = parent.mmapped
        child.brk_start = parent.brk_start
        child.brk_cur = parent.brk_cur
        child.pending = None
        child.pc = parent.pc
        child.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        child.mapped = []
        for (s, e) in parent.mapped:
            map_gaps(child.uc, child.mapped, s, e)
            data = parent.uc.mem_read(s, e - s)
            child.uc.mem_write(s, bytes(data))
        for i in range(31):
            child.uc.reg_write(globals()['UC_ARM64_REG_X%d' % i], parent.uc.reg_read(globals()['UC_ARM64_REG_X%d' % i]))
        child.uc.reg_write(UC_ARM64_REG_SP, parent.uc.reg_read(UC_ARM64_REG_SP))
        child.uc.reg_write(UC_ARM64_REG_PC, parent.uc.reg_read(UC_ARM64_REG_PC))
        child.uc.reg_write(UC_ARM64_REG_PSTATE, parent.uc.reg_read(UC_ARM64_REG_PSTATE))
        try:
            tpidr = parent.uc.reg_read(UC_ARM64_REG_TPIDR_EL0)
            child.uc.reg_write(UC_ARM64_REG_TPIDR_EL0, tpidr)
        except Exception:
            pass
        child.install_hooks()
        child.uc.reg_write(UC_ARM64_REG_X0, 0)  # fork returns 0 in child
        self.procs[pid] = child
        return child

    # ---------------- syscall dispatch
    def handle_syscall(self, p):
        uc = p.uc
        x8 = uc.reg_read(UC_ARM64_REG_X8)
        x0 = uc.reg_read(UC_ARM64_REG_X0)
        x1 = uc.reg_read(UC_ARM64_REG_X1)
        x2 = uc.reg_read(UC_ARM64_REG_X2)
        x3 = uc.reg_read(UC_ARM64_REG_X3)
        x4 = uc.reg_read(UC_ARM64_REG_X4)
        x5 = uc.reg_read(UC_ARM64_REG_X5)
        if self.trace:
            self.log.append("pid %d sys %d args %x %x %x %x %x %x" % (p.pid, x8, x0, x1, x2, x3, x4, x5))
        ret = 0
        action = None
        if x8 == SYS_read:
            fd = x0; buf = x1; cnt = x2
            f = p.fds.get(fd)
            if f is None: ret = -9
            elif f.kind == 'stdin':
                data = f.obj.read(cnt)
                if data:
                    uc.mem_write(buf, data)
                    ret = len(data)
                else:
                    ret = 0
                    # stdin ran dry mid-game: rewind PC to the SVC so the read is
                    # retried once more input is appended (otherwise the guest
                    # observes a premature EOF and the game aborts).
                    uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_PC) - 4)
                    action = ('stdin_empty',)
            elif f.kind == 'memfd':
                m = f.obj
                data = bytes(m.data[m.pos:m.pos+cnt])
                if data:
                    uc.mem_write(buf, data); m.pos += len(data)
                ret = len(data)
            elif f.kind == 'file':
                m = f.obj
                data = bytes(m.data[m.pos:m.pos+cnt])
                uc.mem_write(buf, data); m.pos += len(data)
                ret = len(data)
            else:
                ret = -22
        elif x8 == SYS_write:
            fd = x0; buf = x1; cnt = x2
            data = bytes(uc.mem_read(buf, cnt))
            f = p.fds.get(fd)
            if f is None: ret = -9
            elif f.kind == 'out':
                ret = f.obj.write(data)
            elif f.kind == 'memfd':
                m = f.obj
                if m.pos > len(m.data):
                    m.data += b'\0' * (m.pos - len(m.data))
                m.data[m.pos:m.pos+len(data)] = data
                m.pos += len(data)
                ret = len(data)
            elif f.kind == 'null':
                ret = len(data)
            else:
                ret = -22
        elif x8 == SYS_writev:
            fd = x0; iov = x1; iovcnt = x2
            total = 0
            for i in range(iovcnt):
                base = self._r64(p, iov + i*16)
                ln = self._r64(p, iov + i*16 + 8)
                data = bytes(uc.mem_read(base, ln))
                f = p.fds.get(fd)
                if f and f.kind == 'out': f.obj.write(data)
                elif f and f.kind == 'memfd':
                    m = f.obj; m.data[m.pos:m.pos+ln] = data; m.pos += ln
                total += ln
            ret = total
        elif x8 == SYS_close:
            ret = 0
        elif x8 == SYS_lseek:
            fd = x0; off = struct.unpack('<q', struct.pack('<Q', x1))[0]; whence = x2
            f = p.fds.get(fd)
            if f and f.kind == 'memfd':
                m = f.obj
                if whence == 0: m.pos = off
                elif whence == 1: m.pos += off
                elif whence == 2: m.pos = len(m.data) + off
                ret = m.pos
            else:
                ret = -29
        elif x8 == SYS_memfd_create:
            m = MemFD(p.rstr(x0, 64).decode('latin1'))
            fd = self.alloc_fd(FileObj('memfd', m))
            ret = fd
        elif x8 == SYS_openat:
            path = p.rstr(x1, 256).decode('latin1')
            if self.trace: self.log.append("openat %r" % path)
            if path in ('/dev/null',):
                ret = self.alloc_fd(FileObj('null'))
            elif path == '/proc/self/exe':
                f = FileObj('file', MemFD(path)); f.obj.data = bytearray(p.blob)
                ret = self.alloc_fd(f)
            else:
                # try create regular empty file object
                f = FileObj('file', MemFD(path)); ret = self.alloc_fd(f)
        elif x8 == SYS_fstat or x8 == SYS_newfstatat:
            if x8 == SYS_fstat:
                fd = x0; st = x1
            else:
                fd = x0; st = x2
            # aarch64 struct stat is 128 bytes
            buf = bytearray(128)
            struct.pack_into('<Q', buf, 0, 1)   # st_dev
            struct.pack_into('<Q', buf, 8, 1)   # st_ino
            struct.pack_into('<I', buf, 16, 0o100644)  # st_mode
            struct.pack_into('<I', buf, 20, 1)  # st_nlink
            struct.pack_into('<I', buf, 24, 1000)
            struct.pack_into('<I', buf, 28, 1000)
            struct.pack_into('<Q', buf, 48, 0)  # st_size
            struct.pack_into('<I', buf, 56, 4096)  # blksize
            uc.mem_write(st, bytes(buf))
            ret = 0
        elif x8 == SYS_ioctl:
            ret = -25  # ENOTTY
        elif x8 == SYS_fcntl:
            ret = 0
        elif x8 == SYS_set_tid_address:
            ret = p.pid
        elif x8 == SYS_set_robust_list:
            ret = 0
        elif x8 == SYS_rseq:
            ret = -38  # ENOSYS
        elif x8 == SYS_getrandom:
            n = x1
            uc.mem_write(x0, bytes([(i*37+11)&0xff for i in range(n)]))
            ret = n
        elif x8 == SYS_brk:
            if x0 == 0:
                ret = p.brk_cur
            else:
                p.grow_brk(x0)
                ret = p.brk_cur
        elif x8 == SYS_mmap:
            addr = x0; ln = x1; prot = x2; flags = x3; fd = x4; off = x5
            if addr != 0 and (flags & 0x10):  # MAP_FIXED
                s = adn(addr); e = aup(addr + ln)
                map_gaps(uc, p.mapped, s, e)
                ret = s
            else:
                ret = p.alloc_anon(ln)
        elif x8 == SYS_mprotect or x8 == SYS_munmap:
            ret = 0
        elif x8 == SYS_rt_sigaction:
            # x0=sig, x1=act, x2=oldact, x3=sigsetsize
            if x2:
                uc.mem_write(x2, b'\0'*32)
            ret = 0
        elif x8 == SYS_rt_sigprocmask or x8 == SYS_sigaltstack or x8 == SYS_prctl or x8 == SYS_setitimer or x8 == SYS_getitimer:
            ret = 0
        elif x8 == SYS_getrlimit or x8 == SYS_prlimit64:
            # prlimit64(pid, resource, new, old)
            if x8 == SYS_prlimit64:
                old = x3
            else:
                old = x1
            if old:
                uc.mem_write(old, struct.pack('<QQ', 8*1024*1024, 8*1024*1024))
            ret = 0
        elif x8 == SYS_uname:
            buf = bytearray(390)
            vals = [b'Linux', b'kali', b'6.1.0', b'#1 SMP', b'aarch64', b'(none)']
            for i, v in enumerate(vals):
                buf[i*65:i*65+len(v)] = v
            uc.mem_write(x0, bytes(buf))
            ret = 0
        elif x8 == SYS_getpid or x8 == SYS_gettid:
            ret = p.pid
        elif x8 == SYS_getppid:
            ret = 1
        elif x8 in (SYS_getuid, SYS_geteuid, SYS_getgid, SYS_getegid):
            ret = 1000
        elif x8 == SYS_clock_gettime:
            if x1: uc.mem_write(x1, struct.pack('<QQ', 1700000000, 0))
            ret = 0
        elif x8 == SYS_gettimeofday:
            if x0: uc.mem_write(x0, struct.pack('<QQ', 1700000000, 0))
            if x1: uc.mem_write(x1, struct.pack('<QQ', 0, 0))
            ret = 0
        elif x8 == SYS_futex:
            ret = 0
        elif x8 == SYS_nanosleep:
            ret = 0
        elif x8 == SYS_readlinkat:
            # (dirfd, path, buf, bufsiz)
            s = b'/tmp/challenge'
            uc.mem_write(x2, s[:x3])
            ret = min(len(s), x3)
        elif x8 == SYS_faccessat or x8 == SYS_faccessat2:
            ret = 0
        elif x8 == SYS_sysinfo:
            uc.mem_write(x0, b'\0'*112)
            ret = 0
        elif x8 == SYS_kill or x8 == SYS_tgkill:
            ret = 0
        elif x8 == SYS_ptrace:
            ret, action = self.do_ptrace(p, x0, x1, x2, x3)
        elif x8 == SYS_clone:
            child = self.fork(p)
            uc.reg_write(UC_ARM64_REG_X0, child.pid)
            ret = child.pid
            if self.trace: self.log.append("fork -> %d" % child.pid)
        elif x8 == SYS_wait4:
            pid = x0; status_ptr = x1; options = x2
            child = self.procs.get(pid)
            p.wait_status_ptr = status_ptr
            if child is None:
                ret = -10
            else:
                if child.state == 'running':
                    action = ('run_child', child)
                else:
                    if status_ptr:
                        p.w32(status_ptr, child.status)
                    ret = child.pid
        elif x8 == SYS_execveat or x8 == SYS_execve:
            if x8 == SYS_execveat:
                fd = x0; path = p.rstr(x1, 256); argv_ptr = x2; envp_ptr = x3
                f = p.fds.get(fd)
                blob = bytes(f.obj.data) if (f and f.kind == 'memfd') else None
            else:
                path = p.rstr(x0, 256); argv_ptr = x1; envp_ptr = x2
                blob = None
            if blob is None:
                ret = -2
            else:
                # read argv/envp from old memory
                argv = []
                a = argv_ptr
                while True:
                    ptr = p.r64(a)
                    if ptr == 0: break
                    argv.append(p.rstr(ptr, 256)); a += 8
                envp = []
                a = envp_ptr
                while True:
                    ptr = p.r64(a)
                    if ptr == 0: break
                    envp.append(p.rstr(ptr, 256)); a += 8
                # replace image
                p.load_image(blob, argv, envp, path.decode('latin1') if path else 'inner')
                p.state = 'stopped'
                p.status = (5 << 8) | 0x7f   # SIGTRAP stop on exec
                action = ('exec',)
        elif x8 == SYS_exit or x8 == SYS_exit_group:
            p.state = 'exited'
            p.exitcode = x0 & 0xff
            p.status = (p.exitcode << 8)  # WIFEXITED
            action = ('exit',)
        else:
            if self.trace:
                self.log.append("UNHANDLED sys %d" % x8)
            ret = -38
        if action is None:
            uc.reg_write(UC_ARM64_REG_X0, ret & 0xffffffffffffffff)
            return None
        return action

    def _r64(self, p, addr): return p.r64(addr)

    def do_ptrace(self, p, req, pid, addr, data):
        if req == 0:  # TRACEME
            p.traced = True
            return 0, None
        child = self.procs.get(pid)
        if child is None:
            return -3, None
        if req == 0x4200:  # SETOPTIONS
            return 0, None
        if req == 7:  # CONT
            child.state = 'running'
            return 0, None
        if req in (1, 2, 3):  # PEEKTEXT/PEEKDATA/PEEKUSER
            # On arm64 the peeked word is written to the address given in the 4th arg (data);
            # syscall returns 0 on success.
            try:
                v = struct.unpack('<Q', child.uc.mem_read(addr, 8))[0]
                p.uc.mem_write(data, struct.pack('<Q', v))
                return 0, None
            except Exception:
                return -1, None
        if req in (4, 5):  # POKETEXT/POKEDATA
            child.uc.mem_write(addr, struct.pack('<Q', data & 0xffffffffffffffff))
            return 0, None
        if req == 0x4204:  # GETREGSET
            # addr=NT_PRSTATUS(1), data=iovec ptr (in tracer memory)
            iov_base = p.r64(data)
            iov_len = p.r64(data+8)
            regs = child.get_pt_regs_bytes()
            p.uc.mem_write(iov_base, regs[:min(len(regs), iov_len)])
            p.w64(data+8, min(len(regs), iov_len))
            return 0, None
        if req == 0x4205:  # SETREGSET
            iov_base = p.r64(data)
            iov_len = p.r64(data+8)
            regs = bytes(p.uc.mem_read(iov_base, iov_len))
            child.write_pt_regs(regs)
            return 0, None
        return -1, None

    # run one process until it stops (brk/exit/exec), blocks on child, or empty stdin
    def run(self, p, deadline=None, trace_live=False):
        while True:
            if p.state == 'exited':
                return ('exit', p.exitcode)
            if p.state == 'stopped':
                return ('stopped', p.status)
            if deadline is not None and __import__('time').time() > deadline:
                return ('timeout',)
            p.pending = None
            try:
                p.uc.emu_start(p.uc.reg_read(UC_ARM64_REG_PC), 0, count=2000000)
            except UcError as e:
                return ('error', str(e), hex(p.uc.reg_read(UC_ARM64_REG_PC)))
            if p.pending is None:
                continue  # instruction count limit reached, keep running
            kind = p.pending[0]
            if kind == 'brk':
                p.pending = None
                p.state = 'stopped'
                p.status = (5 << 8) | 0x7f
                return ('stopped', p.status)
            if kind != 'svc':
                p.pending = None
                return ('intr', p.pending)
            p.pending = None
            action = self.handle_syscall(p)
            if trace_live and self.log:
                while self.log_pos < len(self.log):
                    print(self.log[self.log_pos], flush=True); self.log_pos += 1
            if action is None:
                continue
            tag = action[0]
            if tag == 'exit':
                return ('exit', p.exitcode)
            if tag == 'exec':
                return ('exec_stop', p.status)
            if tag == 'stdin_empty':
                return ('stdin_empty',)
            if tag == 'run_child':
                child = action[1]
                # run child until it stops/exits/needs stdin
                r = self.run_child_until_stop(child, deadline, trace_live)
                if r[0] == 'stdin_empty':
                    return ('stdin_empty',)
                if r[0] == 'timeout':
                    return ('timeout',)
                if r[0] == 'error':
                    return r
                # complete wait4: child now stopped or exited
                if p.wait_status_ptr:
                    p.w32(p.wait_status_ptr, child.status)
                p.uc.reg_write(UC_ARM64_REG_X0, child.pid)
                p.wait_status_ptr = 0
                continue

    def run_child_until_stop(self, child, deadline=None, trace_live=False):
        # runs child; when child executes syscalls that need parent (wait4? no), just run
        while True:
            if child.state == 'exited':
                return ('exit', child.exitcode)
            if child.state == 'stopped':
                return ('stopped', child.status)
            r = self.run_single(child, deadline, trace_live)
            if r is not None:
                return r

    def run_single(self, p, deadline=None, trace_live=False):
        # like run() but only handles one blocking event, returns None to keep going
        while True:
            if deadline is not None and __import__('time').time() > deadline:
                return ('timeout',)
            p.pending = None
            try:
                p.uc.emu_start(p.uc.reg_read(UC_ARM64_REG_PC), 0, count=2000000)
            except UcError as e:
                return ('error', str(e), hex(p.uc.reg_read(UC_ARM64_REG_PC)))
            if p.pending is None:
                continue
            kind = p.pending[0]
            if kind == 'brk':
                p.pending = None
                p.state = 'stopped'
                p.status = (5 << 8) | 0x7f
                return ('stopped', p.status)
            if kind != 'svc':
                p.pending = None
                return ('intr', p.pending)
            p.pending = None
            action = self.handle_syscall(p)
            if trace_live and self.log:
                while self.log_pos < len(self.log):
                    print(self.log[self.log_pos], flush=True); self.log_pos += 1
            if action is None:
                continue
            tag = action[0]
            if tag == 'exit':
                return ('exit', p.exitcode)
            if tag == 'exec':
                return ('exec_stop', p.status)
            if tag == 'stdin_empty':
                return ('stdin_empty',)
            if tag == 'run_child':
                child = action[1]
                r = self.run_child_until_stop(child, deadline, trace_live)
                if r[0] == 'stdin_empty':
                    return ('stdin_empty',)
                if r[0] == 'timeout':
                    return ('timeout',)
                if r[0] == 'error':
                    return r
                if p.wait_status_ptr:
                    p.w32(p.wait_status_ptr, child.status)
                p.uc.reg_write(UC_ARM64_REG_X0, child.pid)
                p.wait_status_ptr = 0
                continue

def main():
    outer = open('challenge','rb').read()
    script = b''
    if len(sys.argv) > 1 and sys.argv[1] != '-':
        script = open(sys.argv[1],'rb').read()
    e = Emu(outer, script, trace=('--trace' in sys.argv))
    p = e.outer
    p.wait_status_ptr = 0
    res = e.run(p)
    print("RESULT:", res)
    sys.stdout.buffer.write(b"--- STDOUT ---\n" + bytes(e.out.buf) + b"\n")
    sys.stdout.buffer.write(b"--- STDERR ---\n" + bytes(e.err.buf) + b"\n")
    if '--trace' in sys.argv:
        print("\n".join(e.log[-200:]))
    # dump child output as well? child shares fds 1/2 -> same Out objects

if __name__ == '__main__':
    main()
