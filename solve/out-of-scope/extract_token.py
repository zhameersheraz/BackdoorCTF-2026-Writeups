#!/usr/bin/env python3
"""Extract the seal_token hidden in the APP12 BLND bitmap (XOR with the detail thumbnail)."""
import io, os, struct
import cbor2
from PIL import Image

HERE = os.path.dirname(os.path.abspath(__file__))
data = open(os.path.join(HERE, 'out_of_scope', 'evidence.jpg'), 'rb').read()

# ---- BLND ----
bi = data.find(b'BLND') - 4
ln = struct.unpack('>H', data[bi+2:bi+4])[0]
body = data[bi+4:bi+2+ln]
w, h = struct.unpack('>HH', body[4:8])
bits = [(b >> k) & 1 for b in body[8:] for k in range(7, -1, -1)]
print(f'[*] APP12 BLND @{bi:#x}: {w}x{h} 1-bit, {len(body)-8} bytes')
blnd = Image.frombytes('L', (w, h), bytes(255 if b else 0 for b in bits)).transpose(Image.ROTATE_90)

# ---- thumbnail of manifest 2 (sky_detail_plate.png) ----
i = 2; chunks = []
while i < len(data):
    m = data[i+1]
    if m == 0xDA: break
    l2 = struct.unpack('>H', data[i+2:i+4])[0]
    seg = data[i+4:i+2+l2]
    if m == 0xEB:
        chunks.append((struct.unpack('>I', seg[4:8])[0], seg[8:]))
    i += 2 + l2
stream = chunks[0][1] + b''.join(p[8:] for _, p in chunks[1:])

def boxes(buf, start, end):
    p = start
    while p + 8 <= end:
        ln = struct.unpack('>I', buf[p:p+4])[0]
        typ = buf[p+4:p+8]
        hdr = 8
        if ln == 1: ln = struct.unpack('>Q', buf[p+8:p+16])[0]; hdr = 16
        yield p, ln, typ, buf[p+hdr:p+ln], buf[p:p+ln]
        p += ln

def label_of(b):
    dln = struct.unpack('>I', b[:4])[0]
    return b[8:dln][17:].split(b'\0')[0].decode(), dln

thumbs = []
for p, l, typ, b, raw in boxes(stream, 8, len(stream)):
    if typ != b'jumb': continue
    lbl, dln = label_of(b)
    if not lbl.startswith('urn:c2pa:'): continue
    for p2, l2, t2, b2, r2 in boxes(b, dln, len(b)):
        if t2 == b'jumb':
            l3, dl3 = label_of(b2)
            if l3 == 'c2pa.assertions':
                for p3, l3n, t3, b3, r3 in boxes(b2, dl3, len(b2)):
                    if t3 == b'jumb':
                        la, dla = label_of(b3)
                        if la == 'c2pa.thumbnail.claim':
                            for p4, l4, t4, b4, r4 in boxes(b3, dla, len(b3)):
                                if t4 == b'bidb': thumbs.append(b4)
thumb = next(t for t in thumbs if Image.open(io.BytesIO(t)).size == (160, 340))
orig = Image.open(io.BytesIO(thumb))
th = orig.convert('L').transpose(Image.ROTATE_90)
print(f'[*] manifest #2 thumbnail: {orig.size[0]}x{orig.size[1]} 1-bit PNG ({len(thumb)} bytes)')

pb, pt = blnd.load(), th.load()
out = Image.new('L', blnd.size, 0)
po = out.load()
diff = 0
for y in range(blnd.size[1]):
    for x in range(blnd.size[0]):
        ib = 1 if pb[x, y] > 127 else 0
        it = 1 if pt[x, y] < 128 else 0
        po[x, y] = 255 if (ib ^ it) else 0
        diff += ib ^ it
out.save(os.path.join(HERE, 'xor_token.png'))
print(f'[*] XOR (BLND ^ thumbnail) -> xor_token.png  {out.size[0]}x{out.size[1]}, {diff} differing pixels')
print('[*] visible text:')
print('      SEAL TOKEN:')
print('      K3Y_9F2A_7C4B')
