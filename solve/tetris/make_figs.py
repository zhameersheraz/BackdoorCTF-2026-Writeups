#!/usr/bin/env python3
"""Generate the real analysis figures for the Orbital Tetris writeup."""
import os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch, Rectangle

OUT = "C:/Users/ASUS/Downloads/BackdoorCTF_2026/writeups/tetris/assets"
os.makedirs(OUT, exist_ok=True)
plt.rcParams.update({"font.size": 10, "axes.titlesize": 11})

BLUE = ("#e8f1fb", "#3b6ea5")
RED = ("#fdecea", "#c0392b")
GREEN = ("#e9f7ef", "#1e8449")
ORANGE = ("#fef5e7", "#b9770e")
GREY = ("#f2f3f4", "#566573")
PURPLE = ("#f4ecf7", "#7d3c98")


def box(ax, x, y, w, h, title, body, colors, tfs=9.5, bfs=8.2, mono=False):
    fc, ec = colors
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.005,rounding_size=0.012",
                                fc=fc, ec=ec, lw=1.4))
    ax.text(x + w / 2, y + h - 0.025, title, ha="center", va="top", fontsize=tfs,
            fontweight="bold", color=ec)
    ax.text(x + w / 2, y + h * 0.36, body, ha="center", va="center", fontsize=bfs, color="#222",
            family="monospace" if mono else None)


def arrow(ax, x1, y1, x2, y2, color="#444", rad=0.0, lw=1.4):
    ax.add_patch(FancyArrowPatch((x1, y1), (x2, y2), arrowstyle="-|>", mutation_scale=13,
                                 lw=lw, color=color, shrinkA=1, shrinkB=1,
                                 connectionstyle=f"arc3,rad={rad}"))


# ---------------- 06 blob chunks + VM sections ----------------
fig = plt.figure(figsize=(13.2, 6.0), constrained_layout=True)
gs = fig.add_gridspec(2, 1, height_ratios=[1.1, 1.0])
ax1 = fig.add_subplot(gs[0])
chunks = [
    ("chunk 0  CheckpointData", 272, "#3b6ea5"),
    ("chunk 1  FlagData", 64, "#c0392b"),
    ("chunk 2  VMC bytecode (stack VM)", 46944, "#1e8449"),
    ("chunk 3  VMB bytecode (register VM)", 9624, "#b9770e"),
    ("chunk 4  piece sequence", 30, "#7d3c98"),
    ("chunk 5  piece table", 224, "#566573"),
]
ys = list(range(len(chunks)))[::-1]
ax1.barh(ys, [c[1] for c in chunks], color=[c[2] for c in chunks], height=0.62, alpha=0.85)
ax1.set_xscale("log")
for y, (name, sz, col) in zip(ys, chunks):
    ax1.text(sz * 1.25, y, f"{sz} B", va="center", ha="left", fontsize=8.6, color="#222")
ax1.set_yticks(ys)
ax1.set_yticklabels([c[0] for c in chunks], fontsize=8.6)
ax1.set_xlim(10, 300000)
ax1.set_xlabel("chunk size (bytes, log scale)")
ax1.set_title("TETINST1 blob @ file 0x20e80: 6 XOR-masked chunks, 57,158 bytes total")
ax1.grid(axis="x", alpha=0.3)

ax2 = fig.add_subplot(gs[1])
vmc = [8496, 15720, 15228, 7452]
vmb = [288, 3876, 1716, 3696]
cols = ["#3b6ea5", "#1e8449", "#b9770e", "#7d3c98"]
labels = ["section 0", "section 1", "section 2", "section 3"]
for row, (nm, secs, ins) in enumerate([("VMC (stack VM)", vmc, [708, 1310, 1269, 621]),
                                       ("VMB (register VM)", vmb, [24, 323, 143, 308])]):
    left = 0
    small_i = 0
    for i, (sz, col) in enumerate(zip(secs, cols)):
        ax2.barh(row, sz, left=left, color=col, height=0.55, alpha=0.85,
                 edgecolor="white", lw=1.0)
        if sz >= 4000:
            ax2.text(left + sz / 2, row, f"{sz} B\n{ins[i]} insns", ha="center", va="center",
                     fontsize=7.8, color="white", fontweight="bold")
        elif sz >= 2500:
            ax2.text(left + sz / 2, row, f"{sz} B", ha="center", va="center",
                     fontsize=7.0, color="white", fontweight="bold")
        else:
            yy = row + 0.34 + 0.24 * small_i
            ax2.text(max(left + sz / 2, 1500), yy, f"{sz} B / {ins[i]}", ha="center", va="bottom",
                     fontsize=6.8, color=col)
            small_i += 1
        left += sz
    ax2.text(left + 700, row, f"total {sum(secs)} B, {sum(ins)} x 12-byte insns", va="center",
             fontsize=8.2, color="#333")
ax2.set_yticks([0, 1])
ax2.set_yticklabels(["VMC (stack VM)", "VMB (register VM)"], fontsize=9)
ax2.set_xlim(0, 64000)
ax2.set_ylim(-0.5, 1.75)
ax2.set_xlabel("decrypted bytecode size (bytes)")
ax2.set_title("Decrypted bytecode: 4 sections per VM, 12-byte instructions")
fig.suptitle("Orbital Tetris: what is inside the TETINST1 blob", fontsize=12)
fig.savefig(f"{OUT}/06-chunks.png", dpi=140)
plt.close(fig)
print("saved 06-chunks.png")

# ---------------- 07 mask cancellation ----------------
fig, ax = plt.subplots(figsize=(13.2, 6.2))
ax.set_xlim(0, 1); ax.set_ylim(0, 1); ax.axis("off")
ax.text(0.02, 0.965, "The 0x1ceb00da mask cancels: host prepare, checkpoint check, and flag-key consume",
        fontsize=11.5, fontweight="bold", color="#1f3b5c")

box(ax, 0.02, 0.63, 0.29, 0.25, "1. host prepare (0xd82e)",
    "mem[0x1000+0x20k+i] =\n  digest[k][i]\n  ^ M(k,i)   [mask]", BLUE, bfs=8.6, mono=True)
box(ax, 0.37, 0.63, 0.29, 0.25, "2. VM checkpoint check",
    "mem[0x1280+i]\n  ^ mem[0x1000+0x20(k-1)+i]\n  ^ M(k,i) == 0", ORANGE, bfs=8.6, mono=True)
box(ax, 0.72, 0.63, 0.26, 0.25, "3. result",
    "mem[0x1280+i] == digest[k-1][i]\n(the masked byte cancels\non both sides)", GREEN, bfs=8.6, mono=True)
arrow(ax, 0.31, 0.755, 0.37, 0.755)
arrow(ax, 0.66, 0.755, 0.72, 0.755)
ax.text(0.50, 0.90, "M(k,i) = ((W >> 8*(i&3)) & 0xff) ^ (0x2f*(k+1)) ^ (0x6b*i) ^ 0x5a",
        ha="center", fontsize=9.4, family="monospace", color="#8e2418",
        bbox=dict(fc="#fff8f0", ec="#b9770e", lw=1.0, pad=4))

box(ax, 0.02, 0.20, 0.29, 0.28, "4. finalize (0x1c000)",
    "mem[0x1400] = srcA\n  ^ ((W >> 8*(i&3)) & 0xff)\n  ^ (0x27*i) ^ 0xc3\nmem[0x1410] = srcB\n  ^ (same mask form)", PURPLE, bfs=8.6, mono=True)
box(ax, 0.37, 0.20, 0.29, 0.28, "5. consume the tail",
    "tail[i] = mem[0x1400+i]\n  ^ ((W >> 8*(i&3)) & 0xff)\n  ^ (0x27*i) ^ 0xc3\n= srcA[i]", PURPLE, bfs=8.6, mono=True)
box(ax, 0.72, 0.20, 0.26, 0.28, "6. key material",
    "key msg gets digest[2]\n+ 850 + srcA (raw)\nIV = mem[0x1680]\n= srcB (raw)", GREEN, bfs=8.6, mono=True)
arrow(ax, 0.31, 0.34, 0.37, 0.34)
arrow(ax, 0.66, 0.34, 0.72, 0.34)
ax.text(0.50, 0.115, "every byte that is masked once is unmasked by XORing the exact same byte again -> no secret is hidden by the mask",
        ha="center", fontsize=9.0, color="#333")
fig.suptitle("Orbital Tetris: the masked digests and srcA/srcB reduce to their raw values", fontsize=12)
fig.savefig(f"{OUT}/07-mask.png", dpi=140)
plt.close(fig)
print("saved 07-mask.png")

# ---------------- 08 key message + AES-CTR ----------------
fig, ax = plt.subplots(figsize=(13.2, 6.6))
ax.set_xlim(0, 1); ax.set_ylim(0, 1); ax.axis("off")
ax.text(0.02, 0.975, "70-byte TETRIS-FLAG-KEY-v1 message -> SHA-256 -> AES-256-CTR -> flag",
        fontsize=11.5, fontweight="bold", color="#1f3b5c")
ax.text(0.02, 0.935, "all values from chunk 0 / chunk 1 after the XOR mask is removed",
        fontsize=8.8, color="#444")

# 70-byte strip
x0, wstrip, y, h = 0.03, 0.94, 0.74, 0.11
segs = [
    (18, "TETRIS-FLAG-KEY-v1", BLUE),
    (32, "digest[2]  a38e369f...784991", ORANGE),
    (4, "", PURPLE),
    (16, "srcA  bd86afd7...5d71bbb2", GREEN),
]
x = x0
for nb, label, c in segs:
    w = wstrip * nb / 70
    fc, ec = c
    ax.add_patch(Rectangle((x, y), w, h, fc=fc, ec=ec, lw=1.4))
    if nb == 4:
        ax.text(x + w / 2, y + h + 0.025, "4 B: 850 (52 03 00 00)", ha="center", va="bottom",
                fontsize=8.2, color=ec, fontweight="bold")
    else:
        ax.text(x + w / 2, y + h + 0.025, f"{nb} B", ha="center", va="bottom", fontsize=8.2,
                color=ec, fontweight="bold")
        ax.text(x + w / 2, y + h / 2, label, ha="center", va="center", fontsize=8.0, color="#222",
                family="monospace")
    x += w
for i in (0, 18, 50, 54, 70):
    ax.text(x0 + wstrip * i / 70, y - 0.025, str(i), ha="center", va="top", fontsize=7.5, color="#666")

box(ax, 0.04, 0.52, 0.24, 0.16, "SHA-256", "hashlib.sha256(msg).digest()", BLUE, bfs=8.2)
arrow(ax, 0.16, y, 0.16, 0.68)

box(ax, 0.36, 0.52, 0.27, 0.16, "AES-256-CTR key",
    "4101e06a...74c164\n(32 bytes)", ORANGE, bfs=8.2, mono=True)
arrow(ax, 0.28, 0.60, 0.36, 0.60)

box(ax, 0.04, 0.22, 0.24, 0.15, "IV = srcB", "d9325132...f17c3f41", GREEN, bfs=8.0, mono=True)
box(ax, 0.36, 0.06, 0.27, 0.15, "ciphertext (chunk 1)",
    "e597f6b8...40268523\n16 bytes", PURPLE, bfs=8.0, mono=True)

box(ax, 0.70, 0.18, 0.27, 0.46, "AES-256-CTR",
    "EVP_EncryptInit_ex(ctx,\n  EVP_aes_256_ctr(),\n  key = mem[0x1600],\n  iv  = mem[0x1680])", BLUE, bfs=8.4, mono=True)
arrow(ax, 0.63, 0.58, 0.70, 0.58)
arrow(ax, 0.28, 0.295, 0.70, 0.40)
arrow(ax, 0.63, 0.15, 0.70, 0.26)

box(ax, 0.70, 0.02, 0.27, 0.11, "flag", "flag{vmception!}", GREEN, bfs=10)
arrow(ax, 0.835, 0.18, 0.835, 0.13)

fig.suptitle("Orbital Tetris: key message layout and the final AES-CTR decrypt", fontsize=12)
fig.savefig(f"{OUT}/08-keymsg.png", dpi=140)
plt.close(fig)
print("saved 08-keymsg.png")
