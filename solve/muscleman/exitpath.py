#!/usr/bin/env python3
"""Dump musl's exit -> __stdio_exit -> close_file path."""
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from pwn import ELF, context
context.log_level = "error"
lib = ELF("public/libc.so", checksec=False)
md = Cs(CS_ARCH_X86, CS_MODE_64)
for name, size in (("__stdio_exit", 0x46), ("close_file", 0x50)):
    addr = lib.symbols[name]
    print(f"== {name} @ {addr:#x} ==")
    for ins in md.disasm(lib.read(addr, size), addr):
        print(f"{ins.address:06x}: {ins.mnemonic:8s} {ins.op_str}")
