#!/usr/bin/env python3
"""Build the offline VM record stream that turns appmeta into the recovered banner.

The record layout mirrors the decoded VM: each record names one canvas cell, does
the neighbour-XOR cell update, XORs its record index into the start cell, then
applies a short stencil at that cell.
"""
import base64, json, struct
W, H = 91, 16
N = W * H

FONT = {
    'F': ["11111","10000","10000","11110","10000","10000","10000"],
    'L': ["10000","10000","10000","10000","10000","10000","11111"],
    'A': ["01110","10001","10001","11111","10001","10001","10001"],
    'G': ["01110","10001","10000","10111","10001","10001","01110"],
    '{': ["00011","00100","00100","01000","00100","00100","00011"],
    'C': ["01110","10001","10000","10000","10000","10001","01110"],
    'N': ["10001","11001","10101","10011","10001","10001","10001"],
    'V': ["10001","10001","10001","10001","10001","01010","00100"],
    'S': ["01111","10000","10000","01110","00001","00001","11110"],
    '}': ["11000","00100","00100","00010","00100","00100","11000"],
}

def glyph5(ch):
    return FONT[ch]

def target_canvas():
    text = "FLAG{CANVAS}"
    canvas = bytearray(b' ' * N)
    gw, gap = 5, 1
    total = len(text) * gw + (len(text) - 1) * gap
    x0 = (W - total) // 2
    y0 = (H - 7) // 2
    for k, ch in enumerate(text):
        g = glyph5(ch)
        gx = x0 + k * (gw + gap)
        for r in range(7):
            for c in range(5):
                if g[r][c] == '1':
                    canvas[(y0 + r) * W + gx + c] = ord('#')
    return bytes(canvas)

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

def cell_sum(canvas, cell):
    r, c = divmod(cell, W)
    s = 0
    for dr, dc in ((-1,0),(1,0),(0,-1),(0,1)):
        rr, cc = r + dr, c + dc
        if 0 <= rr < H and 0 <= cc < W:
            s += canvas[rr * W + cc]
    return s & 0xff

def step(canvas, cell, rec_idx, stencil):
    canvas[cell] ^= cell_sum(canvas, cell)
    canvas[cell] ^= rec_idx & 0xff
    for k, b in enumerate(stencil):
        canvas[(cell + k) % N] ^= b

def build():
    init = open('appmeta.bin', 'rb').read()
    assert len(init) == N
    target = target_canvas()
    canvas = bytearray(init)
    records = []
    idx = 0
    for ph in phases():
        for cell in ph:
            # simulate the first two stages to compute the stencil delta
            tmp = bytearray(canvas)
            tmp[cell] ^= cell_sum(tmp, cell)
            tmp[cell] ^= idx & 0xff
            delta = target[cell] ^ tmp[cell]
            step(canvas, cell, idx, [delta])
            records.append((1, cell, bytes([delta])))
            idx += 1
    assert bytes(canvas) == target, (canvas[:20], target[:20])
    blob = bytearray()
    for op, cell, st in records:
        blob += struct.pack('<BHH', op, cell, len(st)) + st
    open('program.b64', 'wb').write(base64.b64encode(blob))
    open('canvas_final.bin', 'wb').write(bytes(canvas))
    print('records', len(records), 'program bytes', len(blob), 'b64', len(base64.b64encode(blob)))
    print('printable', sum(32 <= b < 127 for b in canvas) / N)
    for r in range(H):
        print(''.join(chr(b) for b in canvas[r*W:(r+1)*W]))
    return records

if __name__ == '__main__':
    build()
