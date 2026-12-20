#!/usr/bin/env python3
"""Quick static summary of challenge.elf for the write-up screenshots."""
import struct
from elftools.elf.elffile import ELFFile

from solve import load_chunks

elf = open("challenge.elf", "rb").read()
e = ELFFile(open("challenge.elf", "rb"))
print("== file ==")
print("challenge.elf  %d bytes  %s  %s  entry %#x" % (
    len(elf), e.header["e_type"], e.header["e_machine"], e.header["e_entry"]))
for seg in e.iter_segments():
    if seg["p_type"] == "PT_DYNAMIC":
        for t in seg.iter_tags():
            if t.entry.d_tag == "DT_NEEDED":
                print("  NEEDED", t.needed)

base = elf.find(b"TETINST1")
print("\n== embedded blob ==")
print("TETINST1 at file offset %#x  (section .vma_data, vaddr %#x)" % (base, base))
count = struct.unpack_from("<I", elf, base + 8)[0]
pos = base + 12
sizes = []
for i in range(count):
    sz = struct.unpack_from("<I", elf, pos)[0]
    pos += 4 + sz
    sizes.append(sz)
print("chunks: %d  sizes: %s" % (count, sizes))

chunks = load_chunks(elf)
print("decrypted headers:")
print("  chunk0 %r  CheckpointData" % chunks[0][:8])
print("  chunk1 %r  FlagData" % chunks[1][:8])
print("  chunk4 piece sequence (%d bytes)" % len(chunks[4]))
print("  chunk5 piece table    (%d bytes = 7*4*4 u16)" % len(chunks[5]))

chk, flagd = chunks[0], chunks[1]
ver, mask, seed, target, actions, mcount = struct.unpack_from("<6I", chk, 8)
print("\n== CheckpointData ==")
print("version=%d  mask=%#x  seed=%#x  target=%d  actions=%d  milestones=%d"
      % (ver, mask, seed, target, actions, mcount))
for k in range(3):
    print("digest[%d] %s" % (k, chk[0x20 + 0x20 * k:0x40 + 0x20 * k].hex()))
for k in range(3):
    w = struct.unpack_from("<20H", chk, 0x80 + 0x28 * k)
    print("rows[%d]   %s" % (k, " ".join("%04x" % x for x in w)))
sc = struct.unpack_from("<3I", chk, 0xF8)
print("milestone scores: %s   a: %s   b: %s" % (
    sc, struct.unpack_from("<3H", chk, 0x104), struct.unpack_from("<3H", chk, 0x10A)))

print("\n== FlagData ==")
print("magic=%r version=%d" % (flagd[:8], struct.unpack_from("<I", flagd, 8)[0]))
print("srcA = %s" % flagd[0x0C:0x1C].hex())
print("srcB = %s" % flagd[0x1C:0x2C].hex())
ln = struct.unpack_from("<I", flagd, 0x2C)[0]
print("len  = %d" % ln)
print("ct   = %s" % flagd[0x30:0x30 + ln].hex())

print("\n== VM sections ==")
for name, sizes in [("VMC (stack)", [8496, 15720, 15228, 7452]),
                    ("VMB (regs) ", [288, 3876, 1716, 3696])]:
    print("%s: %s  (12-byte insns: %s)" % (
        name, sizes, [s // 12 for s in sizes]))
print("VMC entry 0x10000, checkpoint builder 0x14000, sha256 0x18da4, finalize 0x1c000")
print("VMC mem: board 0x0..0x9f, piece table 0x200..0x57f, score 0x1308,")
print("         target 0x1100, digest 0x1280, out 0x1600, iv 0x1680, ct 0x1440")
