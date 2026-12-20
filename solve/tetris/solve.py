#!/usr/bin/env python3
"""Orbital Tetris - BackdoorCTF 2026 (rev)

challenge.elf is a C++/SDL2 game with a --replay FILE mode.  The interesting
parts live in an encrypted blob ("TETINST1") at .vma_data 0x20e80:

    chunk 0  CheckpointData   (magic TETCHK1, 0x110 bytes)
    chunk 1  FlagData         (magic TETFLAG1, 0x40 bytes)
    chunk 2  VMC bytecode     (TETVMC1, 4 sections)  - stack VM
    chunk 3  VMB bytecode     (TETVMB1, 4 sections)  - register VM
    chunk 4  piece sequence   (30 bytes)
    chunk 5  piece table      (7 pieces x 4 rotations x 4 row bitmasks)

The host runs the replay through both VMs.  The stack VM ("VMC") validates
every action, accumulates the score and builds three checkpoint messages.
Each checkpoint is SHA-256 hashed and compared against the three 32-byte
digests stored in CheckpointData (after unmasking with the 0x1ceb00da word).
At the end it builds a 70-byte "TETRIS-FLAG-KEY-v1" message:

    "TETRIS-FLAG-KEY-v1"
    || sha256(checkpoint message #3)      (== digest #3 from chunk 0)
    || u32(target_score)                  (850)
    || 16-byte tail (srcA after unmasking)

and stores its SHA-256 at VMC mem 0x1600.  VMC mem 0x1680 holds the 16-byte
IV (srcB after unmasking).  The host then reads the FlagData ciphertext and
decrypts it with EVP_aes_256_ctr(key=mem[0x1600], iv=mem[0x1680]).

So the flag does not need a winning replay: the checkpoint digest check pins
mem[0x1280] to chunk0's third digest, and every mask cancels out.
"""
import hashlib
import struct
import sys

from Crypto.Cipher import AES

ELF = sys.argv[1] if len(sys.argv) > 1 else "challenge.elf"

# --- chunk decryption -------------------------------------------------------
# Loader mask table at file offset 0x20b48 (4 bytes) and the per-chunk
# last-xor key baked into the loader.
TAB = bytes([0x37, 0x91, 0xC4, 0x5E])
LAST = [0x37, 0xFA, 0x37, 0x9B, 0x9B, 0x86]


def decrypt_chunk(c: bytes, idx: int) -> bytes:
    out = bytearray(len(c))
    for i in range(len(c)):
        out[i] = (c[i] ^ ((0x33 * i) & 0xFF) ^ ((i >> 4) & 0xFF)
                  ^ TAB[i & 3] ^ LAST[idx]) & 0xFF
    return bytes(out)


def load_chunks(elf: bytes):
    base = elf.find(b"TETINST1")
    assert base >= 0, "TETINST1 blob not found"
    count = struct.unpack_from("<I", elf, base + 8)[0]
    pos = base + 12
    chunks = []
    for i in range(count):
        size = struct.unpack_from("<I", elf, pos)[0]
        pos += 4
        chunks.append(decrypt_chunk(elf[pos:pos + size], i))
        pos += size
    return chunks


def main():
    elf = open(ELF, "rb").read()
    chunks = load_chunks(elf)
    print("[*] TETINST1: %d chunks, sizes %s" % (len(chunks), [len(c) for c in chunks]))
    print("[*] magic: chunk0=%r chunk1=%r" % (chunks[0][:8], chunks[1][:8]))

    chk, flagd = chunks[0], chunks[1]

    # --- CheckpointData (chunk 0) ------------------------------------------
    assert chk[:8] == b"TETCHK1\x00"
    version, mask, seed, target, actions, count = struct.unpack_from("<6I", chk, 8)
    print("[*] CheckpointData: ver=%d mask=%#x seed=%#x target=%d actions=%d milestones=%d"
          % (version, mask, seed, target, actions, count))
    digests = [chk[0x20 + 0x20 * k:0x40 + 0x20 * k] for k in range(3)]
    for k, d in enumerate(digests):
        print("[*]   milestone digest %d: %s" % (k, d.hex()))

    # --- FlagData (chunk 1) -------------------------------------------------
    assert flagd[:8] == b"TETFLAG1"
    (fver,) = struct.unpack_from("<I", flagd, 8)
    src_a = flagd[0x0C:0x1C]          # 16 bytes
    src_b = flagd[0x1C:0x2C]          # 16 bytes
    (ct_len,) = struct.unpack_from("<I", flagd, 0x2C)
    ct = flagd[0x30:0x30 + ct_len]
    print("[*] FlagData: ver=%d len=%d ct=%s" % (fver, ct_len, ct.hex()))

    # --- VMC memory setup (host prepare, 0xd82e) ----------------------------
    # mem[0x1100] = target score, mem[0x1428] = mask word.
    # mem[0x1400+i] / mem[0x1410+i] are masked copies of src_a / src_b:
    #   m[i] = src[i] ^ ((mask >> 8*(i&3)) & 0xff) ^ (0x27*i) ^ 0xc3
    mem_1400 = bytes(src_a[i] ^ ((mask >> (8 * (i & 3))) & 0xFF) ^ ((0x27 * i) & 0xFF) ^ 0xC3
                     for i in range(16))
    mem_1410 = bytes(src_b[i] ^ ((mask >> (8 * (i & 3))) & 0xFF) ^ ((0x27 * i) & 0xFF) ^ 0xC3
                     for i in range(16))

    # --- VMC finalize (stack_sec3 @0x1c000) ---------------------------------
    # tail[i] = mem[0x1400+i] ^ ((mask >> 8*(i&3)) & 0xff) ^ C[i]
    # iv[i]   = mem[0x1410+i] ^ ((mask >> 8*(i&3)) & 0xff) ^ C[i]
    # with C[i] = (0x27*i) ^ 0xc3 embedded in the VM code -> masks cancel.
    const_c = bytes(((0x27 * i) & 0xFF) ^ 0xC3 for i in range(16))
    tail = bytes(mem_1400[i] ^ ((mask >> (8 * (i & 3))) & 0xFF) ^ const_c[i] for i in range(16))
    iv = bytes(mem_1410[i] ^ ((mask >> (8 * (i & 3))) & 0xFF) ^ const_c[i] for i in range(16))

    # The checkpoint builder (stack_sec1 @0x14000) requires
    # sha256(checkpoint_message #3) == digest #3, so mem[0x1280] is fixed.
    mem_1280 = digests[2]
    msg = b"TETRIS-FLAG-KEY-v1" + mem_1280 + struct.pack("<I", target) + tail
    assert len(msg) == 0x46
    key = hashlib.sha256(msg).digest()
    print("[*] tail (key msg):", tail.hex())
    print("[*] iv            :", iv.hex())
    print("[*] aes-256-ctr key:", key.hex())

    pt = AES.new(key, AES.MODE_CTR, nonce=b"", initial_value=iv).decrypt(ct)
    print("[+] flag:", pt.decode(errors="replace"))


if __name__ == "__main__":
    main()
