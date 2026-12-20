#!/usr/bin/env python3
"""Analysis figures for the Out of Scope writeup (05-store, 06-scope, 07-xor, 08-timelock)."""
import io, json, os, struct
import numpy as np
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, Rectangle, FancyArrowPatch
from PIL import Image
from scipy import ndimage

OUT = 'C:/Users/ASUS/Downloads/BackdoorCTF_2026/writeups/out-of-scope/assets'
os.makedirs(OUT, exist_ok=True)
HERE = os.path.dirname(os.path.abspath(__file__))
DATA = open(os.path.join(HERE, 'out_of_scope', 'evidence.jpg'), 'rb').read()
V = json.load(open(os.path.join(HERE, 'vault.json')))

BLUE = '#2b6cb0'
PURPLE = '#6b46c1'
GREEN = '#2f855a'
ORANGE = '#c05621'
RED = '#c53030'
GREY = '#718096'
LIGHT = '#edf2f7'


def box(ax, x, y, w, h, text, fc='white', ec=BLUE, fs=9, tc='black', weight='normal', lw=1.3, align='center'):
    p = FancyBboxPatch((x, y), w, h, boxstyle='round,pad=0.012,rounding_size=0.02',
                       fc=fc, ec=ec, lw=lw)
    ax.add_patch(p)
    ha = 'center' if align == 'center' else 'left'
    tx = x + w / 2 if align == 'center' else x + 0.012
    ax.text(tx, y + h / 2, text, ha=ha, va='center', fontsize=fs, color=tc, weight=weight)


# ------------------------------------------------------------------ 05-store
def fig_store():
    fig, ax = plt.subplots(figsize=(15, 7.6), dpi=140)
    ax.set_xlim(0, 15); ax.set_ylim(0, 7.6); ax.axis('off')
    ax.set_title('evidence.jpg - C2PA manifest store: three manifests, one vault, all hashes in scope',
                 fontsize=13, weight='bold')

    box(ax, 4.7, 6.85, 5.6, 0.55,
        'c2pa store  (JUMBF superbox, 85,373 B, two APP11 segments)', fc='#e2e8f0', ec='#2d3748', fs=10, weight='bold')

    cols = [
        dict(x=0.25, head='M1  urn:c2pa:8bda74cf-...', title='sky_plate_01.jpg', gen='GIMP 2.10.38',
             signer='Ingest Pipeline 02', ec=BLUE, fc='#ebf8ff',
             asserts=['thumbnail.claim', 'actions.v2', 'hash.data'],
             note='GIMP: created, resized, halftone thumbnail'),
        dict(x=5.05, head='M2  urn:c2pa:a238c0b9-...', title='sky_detail_plate.png', gen='Darktable 4.8.1',
             signer='Export Worker 01', ec=PURPLE, fc='#faf5ff',
             asserts=['thumbnail.claim', 'ingredient.v3  (parentOf M1)', 'actions.v2', 'actions.v2__1', 'hash.data'],
             note='Darktable: crop (30,70,340,160), rotate_90_cw,\ncolor adjust, monochrome_halftone'),
        dict(x=9.85, head='M3  urn:c2pa:2e447c18-...', title='sky_plate_export.jpg', gen='Darktable 4.8.1',
             signer='Export Worker 01', ec=GREEN, fc='#f0fff4',
             asserts=['thumbnail.claim', 'ingredient.v3  (parentOf M1)', 'ingredient.v3__1  (componentOf M2)',
                      'org.kestrel.vault', 'actions.v2', 'actions.v2__1', 'hash.data'],
             note='active manifest: opened + edited'),
    ]
    for c in cols:
        x = c['x']; w = 4.9
        box(ax, x, 5.62, w, 0.95, f"{c['head']}\n{c['title']}  |  {c['gen']}\nsigned by {c['signer']}",
            fc=c['fc'], ec=c['ec'], fs=8.4, weight='bold')
        y = 5.02
        for i, a in enumerate(c['asserts']):
            is_vault = 'vault' in a
            box(ax, x + 0.15, y - i * 0.46, w - 0.3, 0.39, a,
                fc='#fffaf0' if is_vault else 'white',
                ec=ORANGE if is_vault else c['ec'], fs=8.5,
                weight='bold' if is_vault else 'normal', lw=2.0 if is_vault else 1.0)
        yb = y - len(c['asserts']) * 0.46 + 0.05
        ax.text(x + w / 2, yb - 0.08, c['note'], ha='center', va='top', fontsize=7.9, color=GREY, style='italic')
        ax.add_patch(FancyArrowPatch((7.5, 6.85), (x + w / 2, 6.57), arrowstyle='->', mutation_scale=10, color='#2d3748'))

    box(ax, 0.25, 0.22, 14.55, 0.86,
        'checks: 3/3 COSE_Sign1 ES256 signatures valid over the claim CBOR   |   15/15 claim hashed-URI hashes match the assertion bodies\n'
        'root: Kestrel Observatory Root CA (P-256, no name constraints)   |   M3 claim lists 7/7 assertions (3 created + 4 gathered), including org.kestrel.vault',
        fc='#f7fafc', ec='#4a5568', fs=8.7)
    fig.tight_layout()
    fig.savefig(f'{OUT}/05-store.png', bbox_inches='tight', facecolor='white')
    plt.close(fig)
    print('saved 05-store.png')


# ------------------------------------------------------------------ 06-scope
def fig_scope():
    fig = plt.figure(figsize=(15, 6.6), dpi=140)
    gs = fig.add_gridspec(2, 1, height_ratios=[1.0, 1.55], hspace=0.42)
    ax = fig.add_subplot(gs[0])
    ax.set_xlim(0, len(DATA)); ax.set_ylim(0, 1.32); ax.axis('off')
    ax.set_title('evidence.jpg byte layout: hash.data exclusions leave the APP12 BLND segment out of scope',
                 fontsize=13, weight='bold')
    segs = [(0, 20, '#a0aec0', 'SOI\nAPP0'), (20, 85425, '#bee3f8', 'APP11 x2: C2PA JUMBF store (85,405 B)'),
            (85425, 92237, '#fed7d7', 'APP12\nBLND'), (92237, len(DATA), '#c6f6d5', 'DQT, SOF0, DHT, SOS + entropy data')]
    for s, e, c, lbl in segs:
        ax.add_patch(Rectangle((s, 0.55), e - s, 0.34, fc=c, ec='#2d3748', lw=1))
        if e - s > 12000:
            ax.text((s + e) / 2, 0.72, lbl, ha='center', va='center', fontsize=9)
    ax.annotate('APP12 BLND  85425..92237', xy=(88831, 0.89), xytext=(98000, 1.16), ha='center', fontsize=8.6,
                color=RED, weight='bold', arrowprops=dict(arrowstyle='->', color=RED))
    for s, l, lbl, yy in [(20, 85405, 'exclusion 1: start 20, len 85405', 0.40), (85425, 6812, 'exclusion 2: start 85425, len 6812', 0.10)]:
        ax.plot([s, s + l], [yy + 0.06, yy + 0.06], color=ORANGE, lw=2)
        ax.plot([s, s], [yy + 0.06, yy + 0.14], color=ORANGE, lw=2)
        ax.plot([s + l, s + l], [yy + 0.06, yy + 0.14], color=ORANGE, lw=2)
        ax.text((s + s + l) / 2 if l > 20000 else s + l + 1800, yy - 0.01, lbl,
                ha='center' if l > 20000 else 'left', va='top', fontsize=8.2, color=ORANGE, weight='bold')
    ax.text(len(DATA) - 500, 0.42, 'sha256(skip both exclusions) = ccec4b21...88e = hash.data hash  OK',
            ha='right', va='top', fontsize=8.6, color=GREEN, weight='bold')

    ax2 = fig.add_subplot(gs[1])
    ax2.set_xlim(0, 10); ax2.set_ylim(0, 3.5); ax2.axis('off')
    ax2.set_title('The out-of-scope segment: "BLND" = 160 x 340 raw 1-bit bitmap (the detail plate, no hash covers it)',
                  fontsize=11, weight='bold')
    parts = [(0.2, 1.3, "'BLND'", '4 B', '#feb2b2'), (1.5, 1.5, 'width = 160\n(0x00a0)', '2 B', '#fbd38d'),
             (3.0, 1.5, 'height = 340\n(0x0154)', '2 B', '#fbd38d'), (4.5, 5.3, '6,800 bytes = 54,400 bits  (MSB first, 1 = ink)', '', '#e2e8f0')]
    for x, w, t, b, c in parts:
        ax2.add_patch(Rectangle((x, 0.95), w, 0.9, fc=c, ec='#2d3748', lw=1.2))
        ax2.text(x + w / 2, 1.40, t, ha='center', va='center', fontsize=9)
        if b:
            ax2.text(x + w / 2, 0.84, b, ha='center', va='top', fontsize=8, color=GREY)
    ax2.text(0.2, 3.0, 'manifest 3  c2pa.hash.data:', fontsize=9, weight='bold', family='monospace')
    ax2.text(0.2, 2.5, 'exclusions = [(20, 85405), (85425, 6812)]   ->   the JUMBF store and this whole APP12 segment are skipped',
             fontsize=8.8, family='monospace')
    ax2.text(0.2, 0.35, 'The claim hash d39fcd6d... covers the vault assertion itself, so the vault parameters are signed; the BLND pixels are not.',
             fontsize=8.6, color=GREY, style='italic')
    fig.savefig(f'{OUT}/06-scope.png', bbox_inches='tight', facecolor='white')
    plt.close(fig)
    print('saved 06-scope.png')


# ------------------------------------------------------------------ 07-xor
def fig_xor():
    bi = DATA.find(b'BLND') - 4
    ln = struct.unpack('>H', DATA[bi+2:bi+4])[0]
    body = DATA[bi+4:bi+2+ln]
    w, h = struct.unpack('>HH', body[4:8])
    bits = [(b >> k) & 1 for b in body[8:] for k in range(7, -1, -1)]
    blnd = Image.frombytes('L', (w, h), bytes(255 if b else 0 for b in bits)).transpose(Image.ROTATE_90)
    # thumbnail
    i = 2; chunks = []
    while i < len(DATA):
        m = DATA[i+1]
        if m == 0xDA: break
        l2 = struct.unpack('>H', DATA[i+2:i+4])[0]
        seg = DATA[i+4:i+2+l2]
        if m == 0xEB:
            chunks.append((struct.unpack('>I', seg[4:8])[0], seg[8:]))
        i += 2 + l2
    stream = chunks[0][1] + b''.join(p[8:] for _, p in chunks[1:])

    def boxes(buf, start, end):
        p = start
        while p + 8 <= end:
            l = struct.unpack('>I', buf[p:p+4])[0]; typ = buf[p+4:p+8]
            hdr = 8
            if l == 1: l = struct.unpack('>Q', buf[p+8:p+16])[0]; hdr = 16
            yield p, l, typ, buf[p+hdr:p+l], buf[p:p+l]
            p += l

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
    th = Image.open(io.BytesIO(thumb)).convert('L').transpose(Image.ROTATE_90)
    pb, pt = blnd.load(), th.load()
    x = np.zeros((160, 340), dtype=np.uint8)
    for y in range(160):
        for xx in range(340):
            ib = 1 if pb[xx, y] > 127 else 0
            it = 1 if pt[xx, y] < 128 else 0
            x[y, xx] = 255 if (ib ^ it) else 0
    med = ndimage.median_filter((x > 0).astype(np.uint8), size=3)

    fig, axes = plt.subplots(4, 1, figsize=(12.5, 12.5), dpi=140)
    axes[0].imshow(np.asarray(th), cmap='gray', vmin=0, vmax=255, aspect='equal')
    axes[0].set_title('manifest 2  c2pa.thumbnail.claim  (160 x 340, 1-bit PNG, rotated to view)', fontsize=10)
    axes[1].imshow(np.asarray(blnd), cmap='gray', vmin=0, vmax=255, aspect='equal')
    axes[1].set_title('APP12 BLND  (160 x 340, 1-bit, same view): a different halftone of the same detail plate', fontsize=10)
    axes[2].imshow(x, cmap='gray', vmin=0, vmax=255, aspect='equal')
    axes[2].set_title('XOR(BLND, thumbnail): halftone moire + text burned into the pattern', fontsize=10)
    axes[3].imshow(med * 255, cmap='gray', vmin=0, vmax=255, aspect='equal')
    axes[3].set_title('3x3 median of the XOR: SEAL TOKEN:  K3Y_9F2A_7C4B', fontsize=10)
    for a in axes:
        a.set_xticks([]); a.set_yticks([])
    fig.tight_layout()
    fig.savefig(f'{OUT}/07-xor.png', bbox_inches='tight', facecolor='white')
    plt.close(fig)
    print('saved 07-xor.png')


# ------------------------------------------------------------------ 08-timelock
def fig_timelock():
    fig = plt.figure(figsize=(15, 6.8), dpi=140)
    ax = fig.add_axes([0, 0, 1, 1]); ax.set_xlim(0, 15); ax.set_ylim(0, 6.8); ax.axis('off')
    ax.set_title('The vault: a 715,000,000-squaring time-lock, then one SHA-256 and one AES-GCM open',
                 fontsize=13, weight='bold')

    # squaring chain
    y = 5.25
    box(ax, 0.25, y, 1.45, 0.62, 'a\n616 digits', fc='#ebf8ff', ec=BLUE, fs=9)
    xs = [1.7, 3.3, 4.9, 6.5, 8.1]
    labels = ['a^(2^1)', 'a^(2^2)', 'a^(2^3)', '...', 'x_T = a^(2^T) mod N']
    for k, (x0, lab) in enumerate(zip(xs, labels)):
        ax.add_patch(FancyArrowPatch((x0, y + 0.31), (x0 + 1.35, y + 0.31), arrowstyle='->', mutation_scale=11,
                                     color='#2d3748'))
        ax.text(x0 + 0.67, y + 0.50, 'sqr mod N', ha='center', fontsize=7.2, color=GREY)
        w = 1.5 if k < 4 else 2.1
        box(ax, x0 + 1.35, y, w, 0.62, lab, fc='#f0fff4' if k == 4 else 'white',
            ec=GREEN if k == 4 else BLUE, fs=8.8 if k < 4 else 8.2, weight='bold' if k == 4 else 'normal')

    # chunk bars
    ax.text(0.25, 4.55, 'OpenSSL BN_mod_exp with E = 2^steps  (BIGNUM capped at 2^29 bits -> T split in two chunks)',
            fontsize=9.6, weight='bold')
    ax.add_patch(Rectangle((0.25, 3.65), 6.2, 0.5, fc='#bee3f8', ec='#2d3748'))
    ax.text(3.35, 3.90, 'chunk 1: 2^400,000,000   802.6 s   (2.01 us/squaring)', ha='center', va='center', fontsize=8.8)
    ax.add_patch(Rectangle((6.45, 3.65), 4.88, 0.5, fc='#c6f6d5', ec='#2d3748'))
    ax.text(8.89, 3.90, 'chunk 2: 2^315,000,000   646.7 s', ha='center', va='center', fontsize=8.8)
    ax.text(0.25, 3.25, 'T = 715,000,000 sequential squarings, 1449 s (~24 min) total; no shortcut without phi(N) (N is a random 2048-bit semiprime)',
            fontsize=8.8, color=GREY, style='italic')

    # vault box
    box(ax, 0.25, 2.25, 14.0, 0.55,
        'org.kestrel.vault (CBOR, 1546 B):  N (2048-bit)  |  T = 715000000  |  a (2046-bit)  |  cipher aes-256-gcm  |  hash sha256  |  '
        'key_format "decimal(x_T) + \':\' + seal_token"',
        fc='#f7fafc', ec='#4a5568', fs=8.6)

    # key derivation row
    by = 0.95
    box(ax, 0.25, by, 3.55, 0.72, 'decimal(x_T)\n617 decimal digits', fc='#f0fff4', ec=GREEN, fs=8.6)
    box(ax, 3.95, by, 3.05, 0.72, "':'  +  seal_token\nK3Y_9F2A_7C4B", fc='#fffaf0', ec=ORANGE, fs=8.8, weight='bold')
    ax.add_patch(FancyArrowPatch((7.05, by + 0.36), (7.55, by + 0.36), arrowstyle='->', mutation_scale=11, color='#2d3748'))
    box(ax, 7.55, by, 2.3, 0.72, 'SHA-256\nkey = 32 B', fc='#e2e8f0', ec='#2d3748', fs=8.8)
    ax.add_patch(FancyArrowPatch((9.9, by + 0.36), (10.4, by + 0.36), arrowstyle='->', mutation_scale=11, color='#2d3748'))
    box(ax, 10.4, by, 3.85, 0.72, 'AES-256-GCM\nnonce d28e...d7b6 | 34 B ct + 16 B tag', fc='#faf5ff', ec=PURPLE, fs=8.4)
    ax.add_patch(FancyArrowPatch((12.32, by), (12.32, by - 0.32), arrowstyle='->', mutation_scale=11, color='#2d3748'))
    ax.text(12.32, by - 0.40, 'flag', ha='center', va='top', fontsize=10, weight='bold', color=GREEN)
    fig.savefig(f'{OUT}/08-timelock.png', bbox_inches='tight', facecolor='white')
    plt.close(fig)
    print('saved 08-timelock.png')


if __name__ == '__main__':
    fig_store()
    fig_scope()
    fig_xor()
    fig_timelock()
