#!/usr/bin/env python3
"""Show how the VMC memory masks cancel and how the flag key is built."""
import hashlib
import struct

from Crypto.Cipher import AES
from solve import load_chunks

elf = open("challenge.elf", "rb").read()
chk, flagd = load_chunks(elf)[:2]

ver, W, seed, target, actions, mcount = struct.unpack_from("<6I", chk, 8)
digests = [chk[0x20 + 0x20 * k:0x40 + 0x20 * k] for k in range(3)]
srcA, srcB = flagd[0x0C:0x1C], flagd[0x1C:0x2C]
ln = struct.unpack_from("<I", flagd, 0x2C)[0]
ct = flagd[0x30:0x30 + ln]


def wbyte(i):
    return (W >> (8 * (i & 3))) & 0xFF


print("== VMC memory setup (host prepare @0xd82e) ==")
print("mask word W = %#x   target = %d -> mem[0x1100]" % (W, target))
for k in range(3):
    mem = bytes(digests[k][i] ^ wbyte(i) ^ ((0x2F * (k + 1)) & 0xFF)
                ^ ((0x6B * i) & 0xFF) ^ 0x5A for i in range(32))
    print("mem[0x%04x] masked digest %d: %s" % (0x1000 + 0x20 * k, k, mem.hex()))

print("\n== checkpoint builder check (stack_sec1 @0x14000) ==")
print("mem[0x1280+i] = mem[0x1000+0x20*(k-1)+i] ^ Wbyte ^ (0x6b*i) ^ 0x5a ^ ((0x2f*k)&0xff)")
for k in range(3):
    mem = bytes(digests[k][i] ^ wbyte(i) ^ ((0x2F * (k + 1)) & 0xFF)
                ^ ((0x6B * i) & 0xFF) ^ 0x5A for i in range(32))
    got = bytes(mem[i] ^ wbyte(i) ^ ((0x6B * i) & 0xFF) ^ 0x5A
                ^ ((0x2F * (k + 1)) & 0xFF) for i in range(32))
    print("k=%d -> %s  == digest[%d] %s" % (k + 1, got.hex(), k,
          "ok" if got == digests[k] else "MISMATCH"))

print("\n== finalize (stack_sec3 @0x1c000) ==")
mem_1400 = bytes(srcA[i] ^ wbyte(i) ^ ((0x27 * i) & 0xFF) ^ 0xC3 for i in range(16))
mem_1410 = bytes(srcB[i] ^ wbyte(i) ^ ((0x27 * i) & 0xFF) ^ 0xC3 for i in range(16))
const_c = bytes(((0x27 * i) & 0xFF) ^ 0xC3 for i in range(16))
tail = bytes(mem_1400[i] ^ wbyte(i) ^ const_c[i] for i in range(16))
iv = bytes(mem_1410[i] ^ wbyte(i) ^ const_c[i] for i in range(16))
print("mem[0x1400] = %s" % mem_1400.hex())
print("mem[0x1410] = %s" % mem_1410.hex())
print("tail        = %s  (== srcA, masks cancel)" % tail.hex())
print("iv          = %s  (== srcB, masks cancel)" % iv.hex())

msg = b"TETRIS-FLAG-KEY-v1" + digests[2] + struct.pack("<I", target) + tail
key = hashlib.sha256(msg).digest()
print("\n== TETRIS-FLAG-KEY message (%d bytes) ==" % len(msg))
print("  0x00  %s  \"TETRIS-FLAG-KEY-v1\"" % msg[:18].hex())
print("  0x12  %s  digest[2] = sha256(checkpoint #3)" % msg[18:50].hex())
print("  0x32  %s  target score (LE)" % msg[50:54].hex())
print("  0x36  %s  tail" % msg[54:].hex())
print("key = %s" % key.hex())
pt = AES.new(key, AES.MODE_CTR, nonce=b"", initial_value=iv).decrypt(ct)
print("ct  = %s" % ct.hex())
print("pt  = %s" % pt.decode(errors="replace"))
