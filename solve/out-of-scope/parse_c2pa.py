#!/usr/bin/env python3
"""Parse the JUMBF/C2PA boxes out of evidence.jpg and dump them."""
import struct, sys, io, json
import cbor2

PATH = sys.argv[1] if len(sys.argv) > 1 else 'out_of_scope/evidence.jpg'
data = open(PATH, 'rb').read()

# ---- 1. collect APP11 (FFEB) segments, reassemble the JUMBF stream ----
i = 2
chunks = []
while i < len(data):
    assert data[i] == 0xFF, hex(i)
    m = data[i+1]
    if m == 0xDA:
        break
    ln = struct.unpack('>H', data[i+2:i+4])[0]
    seg = data[i+4:i+2+ln]
    if m == 0xEB:
        assert seg[:2] == b'JP', seg[:8]
        # after 'JP': 2 bytes constant 0x0211, then 4-byte box instance number
        en = struct.unpack('>I', seg[4:8])[0]
        chunks.append((en, seg[8:]))
    i += 2 + ln

print(f'APP11 segments: {len(chunks)}')
# group by instance number sequences; each manifest starts at En=1
streams = []
cur = b''
for en, payload in chunks:
    if en == 1 and cur:
        streams.append(cur)
        cur = b''
    if en == 1:
        cur = payload          # starts with the box header
    else:
        cur += payload[8:]     # continuation repeats the 8-byte box header
if cur:
    streams.append(cur)
print('streams:', [len(s) for s in streams])

# ---- 2. JUMBF box parser ----
def parse_boxes(buf, start=0, end=None, depth=0, out=None):
    if out is None:
        out = []
    if end is None:
        end = len(buf)
    p = start
    while p + 8 <= end:
        ln = struct.unpack('>I', buf[p:p+4])[0]
        typ = buf[p+4:p+8]
        hdr = 8
        if ln == 1:
            ln = struct.unpack('>Q', buf[p+8:p+16])[0]
            hdr = 16
        elif ln == 0:
            ln = end - p
        if ln < hdr or p + ln > end:
            print('  '*depth + f'BAD box at {p}: len={ln} typ={typ!r} (end={end})')
            break
        body = buf[p+hdr:p+ln]
        out.append((p, ln, typ, body, depth))
        # superboxes
        if typ in (b'jumb', b'jumd') or typ == b'jumb':
            pass
        if typ == b'jumb':
            # content starts after description box
            # find first child
            parse_boxes(buf, p+hdr, p+ln, depth+1, out)
        p += ln
    return out

for si, s in enumerate(streams):
    print(f'\n===== stream {si}: {len(s)} bytes =====')
    boxes = parse_boxes(s)
    for (p, ln, typ, body, depth) in boxes:
        ind = '  '*depth
        if typ == b'jumb':
            print(f'{ind}JUMB @{p:#x} len={ln}')
        elif typ == b'jumd':
            # uuid(16) toggles(1) label...
            uuid = body[:16].hex()
            toggles = body[16]
            rest = body[17:]
            label = rest.split(b'\0')[0]
            print(f'{ind}DESC @{p:#x} len={ln} uuid={uuid} toggles={toggles:#x} label={label!r}')
        else:
            print(f'{ind}BOX {typ!r} @{p:#x} len={ln}')
