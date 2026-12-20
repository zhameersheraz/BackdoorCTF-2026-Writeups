#!/usr/bin/env python3
"""Static analysis dump used for the write-up screenshots."""
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile
from pwn import ELF, context

context.log_level = "error"
CH = "public/chall"
LIB = "public/libc.so"

e = ELF(CH, checksec=False)
print("== chall ==")
print(e.checksec().strip())
print("arch:", e.arch, "bits:", e.bits, "stripped:", e.elftype)
print("interesting symbols:")
for n in ("religious_buffering", "main"):
    print(f"  {n:20s} {e.symbols[n]:#x}")
print("GOT copy relocations:", {k: hex(v) for k, v in e.got.items() if k in ("stdin", "stdout", "stderr")})

md = Cs(CS_ARCH_X86, CS_MODE_64)
print("\n== main() ==")
for ins in md.disasm(e.read(e.symbols["main"], 0xB2), e.symbols["main"]):
    print(f"{ins.address:04x}: {ins.mnemonic:8s} {ins.op_str}")

lib = ELF(LIB, checksec=False)
print("\n== libc offsets ==")
for n in ("puts", "system", "__stdio_exit", "close_file", "__stderr_FILE", "__stderr_used"):
    print(f"  {n:16s} {lib.symbols[n]:#x}")

print("\n== struct _IO_FILE (DWARF) ==")
with open(LIB, "rb") as f:
    elf = ELFFile(f)
    dw = elf.get_dwarf_info()
    done = False
    for cu in dw.iter_CUs():
        for die in cu.iter_DIEs():
            a = die.attributes.get("DW_AT_name")
            if die.tag == "DW_TAG_structure_type" and a and a.value == b"_IO_FILE" and die.attributes.get("DW_AT_byte_size"):
                print("size:", die.attributes["DW_AT_byte_size"].value)
                for ch in die.iter_children():
                    if ch.tag == "DW_TAG_member":
                        nm = ch.attributes["DW_AT_name"].value.decode()
                        off = ch.attributes["DW_AT_data_member_location"].value
                        print(f"  +0x{off:02x} {nm}")
                done = True
                break
        if done:
            break
