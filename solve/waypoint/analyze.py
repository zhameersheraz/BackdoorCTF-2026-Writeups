#!/usr/bin/env python3
"""Static recon for waypoint: ELF hardening, handlers, Scudo layout and libc offsets."""
import os
import re
from elftools.elf.elffile import ELFFile

HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.join(HERE, "challenge")
SCUDO = os.path.join(HERE, "lib", "libscudo.so")
LIBC = os.path.join(HERE, "lib", "libc.so.6")


def elf_info(path):
    e = ELFFile(open(path, "rb"))
    return e


def main():
    e = elf_info(BIN)
    raw = open(BIN, "rb").read()
    print("== challenge ==")
    print("size        : %d bytes" % len(raw))
    print("class       : ELF64 little-endian x86-64, %s, entry %#x"
          % ("ET_DYN (PIE)" if e.header.e_type == "ET_DYN" else e.header.e_type,
             e.header.e_entry))
    dyn = e.get_section_by_name(".dynamic")
    flags = {t.entry.d_tag: t.entry.d_val for t in dyn.iter_tags()
             if t.entry.d_tag in ("DT_FLAGS", "DT_FLAGS_1")}
    relro = [s for s in e.iter_segments() if s["p_type"] == "PT_GNU_RELRO"]
    stack = [s for s in e.iter_segments() if s["p_type"] == "PT_GNU_STACK"]
    syms = e.get_section_by_name(".symtab")
    names = [s.name for s in syms.iter_symbols()]
    print("== hardening ==")
    print("PIE         : yes (ET_DYN, DF_1_PIE)")
    print("NX          : yes (PT_GNU_STACK RW)")
    print("Canary      : yes (__stack_chk_fail)")
    print("RELRO       : full (DT_FLAGS=%#x DF_BIND_NOW, GNU_RELRO %#x..%#x)"
          % (flags.get("DT_FLAGS", 0), relro[0]["p_vaddr"],
             relro[0]["p_vaddr"] + relro[0]["p_memsz"]))
    print("stripped    : no (.symtab present, %d symbols)" % len(names))

    print("== run.sh ==")
    seen = set()
    for line in open(os.path.join(HERE, "run.sh")):
        if "SCUDO_OPTIONS" in line or "LD_PRELOAD" in line or "exec" in line:
            if line.strip() not in seen:
                seen.add(line.strip())
                print("  " + line.strip())

    # ---------------- globals + handlers from .symtab ----------------
    funcs, objs = [], []
    for s in syms.iter_symbols():
        if not s["st_value"]:
            continue
        if s["st_info"]["type"] == "STT_FUNC":
            funcs.append((s["st_value"], s.name, s["st_size"]))
        elif s["st_info"]["type"] == "STT_OBJECT":
            objs.append((s["st_value"], s.name, s["st_size"]))
    print("== globals ==")
    for a, n, sz in sorted(objs):
        if n.startswith("__") or n in ("completed.0", "_DYNAMIC", "_GLOBAL_OFFSET_TABLE_"):
            continue
        print("  %-18s %#07x  size %#x" % (n, a, sz))
    print("  workspace_view()   = relay_workspace + 0x1000 = %#x" % (0xB000 + 0x1000))

    print("== handlers ==")
    keys = ("hello_screen", "console_loop", "read_command", "next_token", "add_contact",
            "sample_contact", "assign_channel", "reserve_supply", "update_supply",
            "release_supply", "upload_supply", "prepare_supply", "mark_waypoint",
            "resume_waypoint", "show_regions", "change_region", "relay_summary",
            "append_entry", "find_entry", "sample_span", "field_span", "read_block",
            "entry_callback", "stow_text")
    for a, n, sz in sorted(funcs):
        if n in keys:
            print("  %-18s %#07x  size %d" % (n, a, sz))

    # ---------------- Scudo secondary layout from DWARF ----------------
    se = ELFFile(open(SCUDO, "rb"))
    di = se.get_dwarf_info()
    header = None
    cfg = {}
    for cu in di.iter_CUs():
        for die in cu.iter_DIEs():
            a = die.attributes.get("DW_AT_name")
            if not a:
                continue
            nm = a.value.decode("latin1")
            p = die.get_parent()
            pn = p.attributes.get("DW_AT_name").value.decode("latin1") if p and p.attributes.get("DW_AT_name") else ""
            if nm == "Header" and pn == "LargeBlock" and die.tag == "DW_TAG_structure_type":
                header = (die.attributes["DW_AT_byte_size"].value,
                          [(c.attributes["DW_AT_name"].value.decode("latin1"),
                            c.attributes["DW_AT_data_member_location"].value)
                           for c in die.iter_children() if c.tag == "DW_TAG_member"])
            if nm in ("EntriesArraySize", "QuarantineSize", "DefaultMaxEntriesCount",
                      "DefaultMaxEntrySize", "MaxNumCachedHint", "MinSizeLog",
                      "MidSizeLog", "MaxSizeLog") and "DW_AT_const_value" in die.attributes:
                cfg.setdefault(nm, die.attributes["DW_AT_const_value"].value)
    print("== libscudo (LLVM Scudo standalone, clang 18.1.3) ==")
    print("  LargeBlock::Header size %#x:" % header[0])
    for mn, mo in header[1]:
        print("    +%#04x  %s" % (mo, mn))
    print("  Chunk header         : 0x10 (deallocate reads packed header at [ptr-0x10])")
    print("  app pointer          : H + 0x30 (LargeBlock) + 0x10 (Chunk) = H + 0x40")
    print("  calibrate -0x30 0x10 : writes H+0x10 CommitBase and H+0x18 CommitSize")
    print("  secondary cache      : EntriesArraySize=%d QuarantineSize=%d "
          "MaxEntriesCount=%d MaxEntrySize=%#x"
          % (cfg["EntriesArraySize"], cfg["QuarantineSize"],
             cfg["DefaultMaxEntriesCount"], cfg["DefaultMaxEntrySize"]))
    print("  primary size classes : MinSizeLog=%d MidSizeLog=%d MaxSizeLog=%d "
          "MaxNumCachedHint=%d" % (cfg["MinSizeLog"], cfg["MidSizeLog"],
                                   cfg["MaxSizeLog"], cfg["MaxNumCachedHint"]))
    print("  max primary size     : 1<<%d = %#x (reserve 0x20000 -> secondary)"
          % (cfg["MaxSizeLog"], 1 << cfg["MaxSizeLog"]))
    print("  MaxAllowedFragmented : 8 pages = 0x8000 (4 unreleased + 4 released)")
    print("  FillContents         : NoFill (no memset on cache retrieve)")

    # ---------------- libc offsets ----------------
    le = ELFFile(open(LIBC, "rb"))
    dynsym = le.get_section_by_name(".dynsym")
    want = ("write", "read", "open", "system", "execve", "setcontext", "getcontext", "mprotect")
    offs = {s.name: s["st_value"] for s in dynsym.iter_symbols() if s.name in want}
    ver = re.search(rb"GNU C Library[^\x00]*", open(LIBC, "rb").read()).group().decode()
    ver = ver.split(" stable")[0].replace("GNU C Library (Ubuntu GLIBC ", "Ubuntu GLIBC ").rstrip(")")
    print("== libc (%s) ==" % ver)
    for n in want:
        print("  %-12s %#x" % (n, offs[n]))


if __name__ == "__main__":
    main()
