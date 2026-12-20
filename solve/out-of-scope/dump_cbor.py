#!/usr/bin/env python3
"""Dump every CBOR payload of the C2PA manifests in evidence.jpg."""
import struct, sys, json
import cbor2

PATH = sys.argv[1] if len(sys.argv) > 1 else 'out_of_scope/evidence.jpg'
data = open(PATH, 'rb').read()

# ---- reassemble APP11 ----
i = 2
chunks = []
while i < len(data):
    m = data[i+1]
    if m == 0xDA:
        break
    ln = struct.unpack('>H', data[i+2:i+4])[0]
    seg = data[i+4:i+2+ln]
    if m == 0xEB:
        en = struct.unpack('>I', seg[4:8])[0]
        chunks.append((en, seg[8:]))
    i += 2 + ln
stream = chunks[0][1] + chunks[1][1][8:]

# ---- box walk ----
def walk(buf, start, end, depth=0, path=''):
    p = start
    while p + 8 <= end:
        ln = struct.unpack('>I', buf[p:p+4])[0]
        typ = buf[p+4:p+8]
        hdr = 8
        if ln == 1:
            ln = struct.unpack('>Q', buf[p+8:p+16])[0]; hdr = 16
        if ln < hdr or p + ln > end:
            print('BAD', p, ln, typ); return
        body = buf[p+hdr:p+ln]
        label = None
        if typ == b'jumd':
            label = body[17:].split(b'\0')[0].decode('utf-8', 'replace')
            print('  '*depth + f'[{p:#x}] DESC {label}')
            yield ('desc', label, p, ln, body)
        elif typ == b'jumb':
            print('  '*depth + f'[{p:#x}] JUMB {ln}')
            yield from walk(buf, p+hdr, p+ln, depth+1, path)
        elif typ == b'cbor':
            print('  '*depth + f'[{p:#x}] CBOR {ln-8} bytes')
            yield ('cbor', label, p, ln, body)
        else:
            print('  '*depth + f'[{p:#x}] {typ!r} {ln}')
            yield ('other', typ, p, ln, body)
        p += ln

def summarize(o, indent=0, maxbytes=80):
    sp = '  '*indent
    if isinstance(o, dict):
        for k, v in o.items():
            ks = k if isinstance(k, str) else repr(k)
            if isinstance(v, (dict, list)):
                print(f'{sp}{ks}:')
                summarize(v, indent+1)
            else:
                print(f'{sp}{ks}: {short(v, maxbytes)}')
    elif isinstance(o, list):
        for idx, v in enumerate(o):
            if isinstance(v, (dict, list)):
                print(f'{sp}- [{idx}]')
                summarize(v, indent+1)
            else:
                print(f'{sp}- {short(v, maxbytes)}')
    else:
        print(f'{sp}{short(o, maxbytes)}')

def short(v, maxbytes=80):
    if isinstance(v, bytes):
        if len(v) <= maxbytes:
            return f'<{len(v)} bytes> {v.hex()}'
        return f'<{len(v)} bytes> {v[:32].hex()}...{v[-16:].hex()}'
    if isinstance(v, str) and len(v) > 160:
        return repr(v[:120] + '...' + v[-40:]) + f' (len {len(v)})'
    return repr(v)

current = None
for kind, label, p, ln, body in walk(stream, 0, len(stream)):
    if kind == 'desc':
        current = label
    elif kind == 'cbor':
        print(f'\n===== CBOR label={current} @{p:#x} =====')
        try:
            obj = cbor2.loads(body)
        except Exception as e:
            print('CBOR decode error:', e, body[:40].hex())
            continue
        if current == 'c2pa.signature':
            # print keys only
            print('keys:', list(obj.keys()) if isinstance(obj, dict) else type(obj))
            if isinstance(obj, dict):
                for k, v in obj.items():
                    if k == 'x5chain':
                        print(f'x5chain: {len(v)} certs')
                        for ci, c in enumerate(v):
                            print(f'  cert[{ci}]: {len(c)} bytes, der head {c[:16].hex()}')
                    else:
                        print(f'  {k}: {short(v)}')
        else:
            summarize(obj, 0)
        print()
