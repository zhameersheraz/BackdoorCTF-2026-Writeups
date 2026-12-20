#!/usr/bin/env python3
"""Chronicle static analysis helper: checksec-ish info, symbols, key functions."""
from pwn import ELF, context
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
import struct

context.log_level = 'error'
PATH = 'challenge'
data = open(PATH, 'rb').read()
e = ELF(PATH)

def sec(name):
    s = e.get_section_by_name(name)
    return s.data() if s else b''

print('== binary ==')
print(f'arch      : {e.arch} {e.bits}-bit')
print(f'type      : {"PIE" if e.pie else "no PIE"}')
print(f'RELRO     : {"full" if e.relro == "full" else e.relro}')
print(f'canary    : {"yes" if "__stack_chk_fail" in e.got else "no"}')
gstack = next(s for s in e.segments if s.header.p_type == 'PT_GNU_STACK')
print(f'NX        : {"yes" if not (gstack.header.p_flags & 1) else "no"}')
print(f'stripped  : {"yes" if not e.symbols else "no"}')
print(f'libc      : bundled glibc + libscudo.so (LD_PRELOAD)')

print()
print('== globals ==')
for name in ['keepalive', 'draft_count', 'drafts', 'bundle', 'bundle_len',
             'dossier', 'dossier_index', 'board_state', 'workroom', 'compositor']:
    print(f'{name:14s} 0x{e.symbols[name]:x}')

print()
print('== commands ==')
for off in [0x50d7, 0x50f8, 0x50fd, 0x5102, 0x5109, 0x510f, 0x513a]:
    end = data.find(b'\0', off)
    print(f'0x{off:x}: {data[off:end].decode()}')

def dis(start, n, label):
    print()
    print(f'== {label} ==')
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    for ins in md.disasm(data[start:start + n], start):
        line = f'{ins.address:04x}: {ins.mnemonic:8s} {ins.op_str}'
        for op in ins.operands:
            if op.type == 3 and op.mem.base == 41:  # X86_REG_RIP
                tgt = ins.address + ins.size + op.mem.disp
                line += f'  ; 0x{tgt:x}'
        print(line)

dis(0x1cf0, 0x5e, 'draft_shelve: free, keep pointer, clear active')
dis(0x2f20, 0x11a, 'entry_check: JRNL + len/cap + buf inside board_state')
dis(0x2180, 0x3f, 'display_show: indirect call via board_state+0x40')
dis(0x30b0, 0x25, 'gadgets at end of .text')
print()
print('== PIE leak source ==')
print('render_entry (stored in freed compositor chunk at +0x18): 0x1210')
print('vector_shift = 0x30d0  pop_rax = 0x30b0  syscall = 0x30c0')
print('board_state  = 0xb000  show fn ptr = board_state+0x40')
