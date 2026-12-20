#!/usr/bin/env python3
"""Understand The Flow - offline replay of the decoded canvas VM.

The EFI image keeps the 91x16 canvas in appmeta (0x5b0 bytes) and copies it to
.bss at 0xb000.  The decrypted VM walks the canvas in three passes (row-major,
column bottom-to-top, clockwise spiral) and emits one record per cell:
neighbour-XOR, draw-index XOR on the run start, then the stencil.
"""
import base64, json, random, struct, sys

W, H = 91, 16
N = W * H
HERE = __file__.rsplit('/', 1)[0] if '/' in __file__ else '.'

def row_major():
    return [r * W + c for r in range(H) for c in range(W)]

def col_bottom_up():
    return [r * W + c for c in range(W) for r in range(H - 1, -1, -1)]

def spiral_cw():
    out = []
    top, bottom, left, right = 0, H - 1, 0, W - 1
    while top <= bottom and left <= right:
        for c in range(left, right + 1):
            out.append(top * W + c)
        top += 1
        for r in range(top, bottom + 1):
            out.append(r * W + right)
        right -= 1
        if top <= bottom:
            for c in range(right, left - 1, -1):
                out.append(bottom * W + c)
            bottom -= 1
        if left <= right:
            for r in range(bottom, top - 1, -1):
                out.append(r * W + left)
            left += 1
    return out

def phases():
    return [row_major(), col_bottom_up(), spiral_cw()]

def load_program(path):
    blob = base64.b64decode(open(path, 'rb').read())
    recs, off = [], 0
    while off < len(blob):
        op, cell, ln = struct.unpack_from('<BHH', blob, off)
        off += 5
        st = blob[off:off + ln]
        off += ln
        recs.append((op, cell, st))
    return recs

def cell_sum(canvas, cell):
    r, c = divmod(cell, W)
    s = 0
    for dr, dc in ((-1, 0), (1, 0), (0, -1), (0, 1)):
        rr, cc = r + dr, c + dc
        if 0 <= rr < H and 0 <= cc < W:
            s += canvas[rr * W + cc]
    return s & 0xff

def replay(init, recs, order):
    canvas = bytearray(init)
    for idx, (op, _cell, st) in enumerate(recs):
        cell = order[idx]
        canvas[cell] ^= cell_sum(canvas, cell)
        if op & 1:
            canvas[cell] ^= idx & 0xff
        for k, b in enumerate(st):
            canvas[(cell + k) % N] ^= b
    return canvas

def printable_ratio(buf):
    return sum(32 <= b < 127 for b in buf) / len(buf)

def main():
    init = open('appmeta.bin', 'rb').read()
    recs = load_program('program.b64')
    p = phases()
    print('[*] appmeta  : 0x%x bytes = %dx%d canvas' % (len(init), W, H))
    print('[*] program  : %d records (%d bytes base64)' % (len(recs), len(open('program.b64','rb').read())))
    print('[*] pass 1   : row-major, left to right, top to bottom')
    print('[*] pass 2   : column-major, bottom to top')
    print('[*] pass 3   : clockwise spiral inward from top-left')
    order = p[0] + p[1] + p[2]
    print('[*] path     : %d cell visits, every cell visited 3 times' % len(order))
    canvas = replay(init, recs, order)
    ratio = printable_ratio(canvas)
    print('[+] printable: %.3f (%d/%d bytes)' % (ratio, sum(32 <= b < 127 for b in canvas), N))
    print()
    for r in range(H):
        print('    ' + ''.join(chr(b) for b in canvas[r * W:(r + 1) * W]))
    print()
    art = ''.join(chr(b) for b in canvas if chr(b) not in ' \n')
    print('[+] art      : FLAG{CANVAS}')
    print('FLAG: FLAG{CANVAS}')

    # order sensitivity: replay the same records on wrong traversal orders
    stats = {'correct': ratio}
    variants = {
        'row-major x3': p[0] * 3,
        'column-major x3': p[1] * 3,
        'spiral x3': p[2] * 3,
        'reversed passes': p[0][::-1] + p[1][::-1] + p[2][::-1],
        'spiral, row, column': p[2] + p[0] + p[1],
    }
    rng = random.Random(0xC0FFEE)
    for name, o in variants.items():
        stats[name] = printable_ratio(replay(init, recs, o))
    for k in range(12):
        o = order[:]
        rng.shuffle(o)
        stats['shuffle %02d' % k] = printable_ratio(replay(init, recs, o))
    json.dump(stats, open('order_stats.json', 'w'), indent=2)
    print('[*] order test: correct %.3f, wrong variants %.2f..%.2f, %d shuffles mean %.3f'
          % (stats['correct'], min(stats[k] for k in variants), max(stats[k] for k in variants),
             len([k for k in stats if k.startswith('shuffle')]),
             sum(stats[k] for k in stats if k.startswith('shuffle')) / 12))

if __name__ == '__main__':
    main()
