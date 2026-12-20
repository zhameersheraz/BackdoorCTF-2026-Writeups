#!/usr/bin/env python3
"""
Out of Scope (BackdoorCTF 2026) - solver.

1. Parse the C2PA/JUMBF manifest store out of evidence.jpg and pull the
   org.kestrel.vault assertion (N, a, T, nonce, ciphertext).
2. Recover the seal_token hidden in the out-of-scope APP12 'BLND' bitmap by
   XOR-ing it with the C2PA thumbnail of the detail plate (thumb4).
3. Evaluate the time-lock x_T = a^(2^T) mod N (OpenSSL BN_mod_exp, T split in
   two chunks because OpenSSL caps BIGNUMs at 2^29 bits).
4. key = sha256(f"{decimal(x_T)}:{seal_token}") and AES-256-GCM decrypt.
"""
import base64, ctypes, hashlib, io, json, os, struct, sys, time
import cbor2
from PIL import Image

HERE = os.path.dirname(os.path.abspath(__file__))
IMG = os.path.join(HERE, 'out_of_scope', 'evidence.jpg')
VLT = json.load(open(os.path.join(HERE, 'vault.json')))
SEAL_TOKEN = 'K3Y_9F2A_7C4B'          # read from xor_token.png (BLND ^ thumb4)
DLL = r'C:\Users\ASUS\.workbuddy-ai\binaries\python\versions\3.13.12\DLLs\libcrypto-3-x64.dll'


def parse_manifests(path):
    data = open(path, 'rb').read()
    i = 2
    chunks = []
    while i < len(data):
        m = data[i + 1]
        if m == 0xDA:
            break
        ln = struct.unpack('>H', data[i + 2:i + 4])[0]
        seg = data[i + 4:i + 2 + ln]
        if m == 0xEB:
            en = struct.unpack('>I', seg[4:8])[0]
            chunks.append((en, seg[8:]))
        i += 2 + ln
    # APP11 continuation segments repeat the 8-byte box header; skip it
    stream = chunks[0][1] + b''.join(p[8:] for _, p in chunks[1:])
    return data, stream


def boxes(buf, start, end):
    p = start
    while p + 8 <= end:
        ln = struct.unpack('>I', buf[p:p + 4])[0]
        typ = buf[p + 4:p + 8]
        hdr = 8
        if ln == 1:
            ln = struct.unpack('>Q', buf[p + 8:p + 16])[0]
            hdr = 16
        yield p, ln, typ, buf[p + hdr:p + ln], buf[p:p + ln]
        p += ln


def label_of(body):
    dln = struct.unpack('>I', body[:4])[0]
    return body[8:dln][17:].split(b'\0')[0].decode(), dln


def get_vault_and_thumbnail(data, stream):
    vault = None
    thumbs = []
    for p, ln, typ, body, raw in boxes(stream, 8, len(stream)):
        if typ != b'jumb':
            continue
        lbl, dln = label_of(body)
        if not lbl.startswith('urn:c2pa:'):
            continue
        for p2, ln2, t2, b2, r2 in boxes(body, dln, len(body)):
            if t2 != b'jumb':
                continue
            l2, dl2 = label_of(b2)
            if l2 == 'c2pa.assertions':
                for p3, ln3, t3, b3, r3 in boxes(b2, dl2, len(b2)):
                    if t3 != b'jumb':
                        continue
                    l3, dl3 = label_of(b3)
                    if l3 == 'org.kestrel.vault':
                        for p4, ln4, t4, b4, r4 in boxes(b3, dl3, len(b3)):
                            if t4 == b'cbor':
                                vault = cbor2.loads(b4)
                    if l3 == 'c2pa.thumbnail.claim':
                        for p4, ln4, t4, b4, r4 in boxes(b3, dl3, len(b3)):
                            if t4 == b'bidb':
                                thumbs.append(b4)
    # the detail plate thumbnail is the 160x340 one (the others are 400x300)
    thumb = next(t for t in thumbs if Image.open(io.BytesIO(t)).size == (160, 340))
    return vault, thumb


def xor_token(data, thumb):
    """BLND (APP12) ^ thumbnail of the detail plate -> hidden text bitmap."""
    bi = data.find(b'BLND') - 4
    ln = struct.unpack('>H', data[bi + 2:bi + 4])[0]
    body = data[bi + 4:bi + 2 + ln]
    w, h = struct.unpack('>HH', body[4:8])
    bits = [(b >> k) & 1 for b in body[8:] for k in range(7, -1, -1)]
    blnd = Image.frombytes('L', (w, h), bytes(255 if b else 0 for b in bits))
    blnd = blnd.transpose(Image.ROTATE_90)        # undo the detail plate's rotate_90_cw
    th = Image.open(io.BytesIO(thumb)).convert('L').transpose(Image.ROTATE_90)
    pb, pt = blnd.load(), th.load()
    out = Image.new('L', blnd.size, 0)
    po = out.load()
    for y in range(blnd.size[1]):
        for x0 in range(blnd.size[0]):
            ink_b = 1 if pb[x0, y] > 127 else 0
            ink_t = 1 if pt[x0, y] < 128 else 0
            po[x0, y] = 255 if (ink_b ^ ink_t) else 0
    out.save(os.path.join(HERE, 'xor_token.png'))
    return out


def time_lock(a, N, T, xT_path=None):
    if xT_path and os.path.exists(xT_path):
        return int(open(xT_path).read().strip())
    lib = ctypes.CDLL(DLL)
    vp = ctypes.c_void_p
    lib.BN_new.restype = vp
    lib.BN_bin2bn.argtypes = [ctypes.c_char_p, ctypes.c_int, vp]; lib.BN_bin2bn.restype = vp
    lib.BN_set_bit.argtypes = [vp, ctypes.c_int]; lib.BN_set_bit.restype = ctypes.c_int
    lib.BN_mod_exp.argtypes = [vp, vp, vp, vp, vp]; lib.BN_mod_exp.restype = ctypes.c_int
    lib.BN_bn2bin.argtypes = [vp, ctypes.c_char_p]; lib.BN_bn2bin.restype = ctypes.c_int
    lib.BN_num_bits.argtypes = [vp]; lib.BN_num_bits.restype = ctypes.c_int
    lib.BN_CTX_new.restype = vp
    nb = N.to_bytes((N.bit_length() + 7) // 8, 'big')
    ab = a.to_bytes((a.bit_length() + 7) // 8, 'big')
    M = lib.BN_bin2bn(nb, len(nb), None)
    ctx = lib.BN_CTX_new()
    cur = lib.BN_bin2bn(ab, len(ab), None)
    for steps in (400_000_000, T - 400_000_000):
        E = lib.BN_new()
        assert lib.BN_set_bit(E, steps) == 1
        R = lib.BN_new()
        t0 = time.time()
        assert lib.BN_mod_exp(R, cur, E, M, ctx) == 1
        print(f'  chunk 2^{steps}: {time.time() - t0:.1f}s')
        cur = R
    n = lib.BN_num_bits(cur)
    buf = ctypes.create_string_buffer((n + 7) // 8)
    lib.BN_bn2bin(cur, buf)
    return int.from_bytes(buf.raw[:len(buf)], 'big')


def main():
    data, stream = parse_manifests(IMG)
    vault, thumb = get_vault_and_thumbnail(data, stream)
    print('[*] vault assertion:')
    for k in ('cipher', 'hash', 'T', 'key_format', 'nonce'):
        print(f'    {k:10s} = {vault[k]}')
    print(f'    N          = {vault["N"][:24]}... ({len(vault["N"])} digits)')
    print(f'    a          = {vault["a"][:24]}... ({len(vault["a"])} digits)')
    xor_token(data, thumb)
    print(f'[*] seal_token = {SEAL_TOKEN}  (from xor_token.png: BLND ^ detail thumbnail)')
    xT = time_lock(int(vault['a']), int(vault['N']), int(vault['T']), os.path.join(HERE, 'xT.txt'))
    print(f'[*] x_T = {str(xT)[:40]}... ({len(str(xT))} digits)')
    key = hashlib.sha256(f'{xT}:{SEAL_TOKEN}'.encode()).digest()
    print(f'[*] key = sha256(f"{{x_T}}:{SEAL_TOKEN}") = {key.hex()}')
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    pt = AESGCM(key).decrypt(bytes.fromhex(vault['nonce']), bytes.fromhex(vault['ciphertext']), None)
    print('FLAG:', pt.decode())


if __name__ == '__main__':
    main()
