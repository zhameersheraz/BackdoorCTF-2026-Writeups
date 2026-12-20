#!/usr/bin/env python3
"""Static recon for sstvDecoder: ELF info, symbols, seccomp filter, libc offsets."""
import os, struct, sys
from elftools.elf.elffile import ELFFile

HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.join(HERE, 'challenge')
LIBC = os.path.join(HERE, 'lib', 'libc.so.6')

SYSCALLS = {
    0: 'read', 1: 'write', 2: 'open', 3: 'close', 5: 'fstat', 8: 'lseek',
    9: 'mmap', 10: 'mprotect', 11: 'munmap', 12: 'brk', 13: 'rt_sigaction',
    14: 'rt_sigprocmask', 15: 'rt_sigreturn', 17: 'pread64', 20: 'writev',
    60: 'exit', 158: 'arch_prctl', 202: 'futex', 231: 'exit_group',
    257: 'openat', 262: 'newfstatat', 318: 'getrandom', 332: 'statx',
    59: 'execve', 322: 'execveat',
}


def main():
    data = open(BIN, 'rb').read()
    e = ELFFile(open(BIN, 'rb'))
    print('== file ==')
    print('path        : challenge (%d bytes)' % len(data))
    print('class       : ELF64 little-endian x86-64, %s' % e['e_type'])
    print('entry       : %#x' % e['e_entry'])
    phdrs = list(e.iter_segments())
    types = [p['p_type'] for p in phdrs]
    print('PIE         : %s' % ('yes' if e['e_type'] == 'ET_DYN' else 'no'))
    print('NX          : %s' % ('yes' if 'PT_GNU_STACK' in types and
                                 not (phdrs[types.index('PT_GNU_STACK')]['p_flags'] & 1) else 'no'))
    print('RELRO       : %s' % ('yes' if 'PT_GNU_RELRO' in types else 'no'))
    dyn = e.get_section_by_name('.dynamic')
    bind_now = any(t.entry.d_val & 1 for t in dyn.iter_tags() if t.entry.d_tag == 'DT_FLAGS_1')
    print('BIND_NOW    : %s' % ('yes' if bind_now else 'no (partial RELRO)'))

    print('\n== symbols ==')
    symtab = e.get_section_by_name('.symtab')
    want = ['slots', 'slot_size', 'do_upload', 'do_convert', 'do_unload',
            'parse_wav', 'find_leader', 'read_vis', 'decode_robot36',
            'install_seccomp', 'main', 'is_safe_filename', 'find_free_slot']
    for s in symtab.iter_symbols():
        if s.name in want:
            print('%-18s %#06x  size=%#x' % (s.name, s['st_value'], s['st_size']))

    print('\n== strings ==')
    ro = e.get_section_by_name('.rodata')
    rb = ro.data()
    base = ro['sh_addr']
    for needle in [b'1) upload', b'2) convert', b'3) unload', b'4) quit',
                   b'file name: ', b'Enter size of wav file: ', b'Enter wav file data: ',
                   b'notes: ', b'uploaded into slot %d', b'slot index: ',
                   b'slot %d released', b'unsupported or invalid SSTV mode (vis=%d)',
                   b'Your image was decoded successfully.', b'could not find SSTV header']:
        i = rb.find(needle)
        print('%#06x  %r' % (base + i, needle.decode()))

    print('\n== seccomp BPF (rodata 0x4240, 57 insns) ==')
    off = rb.find(struct.pack('<HBBI', 0x20, 0, 0, 4))
    allowed, killed = [], []
    for i in range(57):
        code, jt, jf, k = struct.unpack('<HBBI', rb[off + i * 8: off + i * 8 + 8])
        if code == 0x15 and jt == 0 and jf == 1:      # JEQ -> next is ALLOW/KILL
            nxt = struct.unpack('<HBBI', rb[off + (i + 1) * 8: off + (i + 2) * 8])[0]
            if nxt == 0x0006:
                action = struct.unpack('<I', rb[off + (i + 1) * 8 + 4: off + (i + 2) * 8])[0]
                name = SYSCALLS.get(k, str(k))
                (killed if action == 0x80000000 else allowed).append((k, name))
    print('explicitly killed : ' + ', '.join('%d=%s' % x for x in killed))
    print('allowed (%d)      : ' % len(allowed) + ', '.join('%d=%s' % x for x in allowed))
    print('default           : KILL')

    print('\n== bundled libc (%s) ==' % os.path.basename(LIBC))
    le = ELFFile(open(LIBC, 'rb'))
    ver = None
    for sec in le.iter_sections():
        if sec.name == '.comment':
            ver = sec.data()
    dynsym = le.get_section_by_name('.dynsym')
    for s in dynsym.iter_symbols():
        if s.name in ('_IO_list_all', '_IO_2_1_stderr_', '_IO_2_1_stdout_',
                      '_IO_wfile_jumps', 'setcontext', 'exit', 'open', 'read', 'write'):
            print('%-18s %#08x' % (s.name, s['st_value']))
    print('unsorted_chunks   %#08x  (main_arena+0x60, read from freed chunk)' % 0x204b20)
    print('pivot gadget      %#08x  mov rsp,rbx; mov rdi,[rsp]; test rdi,rdi; call setcontext' % 0x5ef84)
    print('pop rdi;ret       %#08x' % 0x10c08d)
    print('pop rsi;ret       %#08x' % 0x110b7d)
    print('pop rdx;...;ret   %#08x  pop rdx; xor eax,eax; pop rbx; pop r12; pop r13; pop rbp; ret' % 0xb513c)
    print('pop rax;ret       %#08x' % 0xdd337)
    print('syscall;ret       %#08x' % 0x99096)


if __name__ == '__main__':
    main()
