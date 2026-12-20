#!/usr/bin/env python3
"""Generate the real analysis figures for the Chronicle writeup."""
import os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch

OUT = "C:/Users/ASUS/Downloads/BackdoorCTF_2026/writeups/chronicle/assets"
os.makedirs(OUT, exist_ok=True)
plt.rcParams.update({"font.size": 9.5})

BLUE = ("#e8f1fb", "#3b6ea5")
RED = ("#fdecea", "#c0392b")
GREEN = ("#e9f7ef", "#1e8449")
ORANGE = ("#fef5e7", "#b9770e")
GREY = ("#f2f3f4", "#566573")


def box(ax, x, y, w, h, title, body, colors, tfs=9.5, bfs=8.2):
    fc, ec = colors
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.006,rounding_size=0.012",
                                fc=fc, ec=ec, lw=1.4, mutation_aspect=1.0))
    ax.text(x + w / 2, y + h - 0.035, title, ha="center", va="top", fontsize=tfs,
            fontweight="bold", color=ec)
    ax.text(x + w / 2, y + h * 0.42, body, ha="center", va="center", fontsize=bfs, color="#222")


def arrow(ax, x1, y1, x2, y2, color="#444", rad=0.0):
    ax.add_patch(FancyArrowPatch((x1, y1), (x2, y2), arrowstyle="-|>", mutation_scale=13,
                                 lw=1.3, color=color, shrinkA=1, shrinkB=1,
                                 connectionstyle=f"arc3,rad={rad}"))


# ---------------- 06 heap reuse: display leak + journal UAF ----------------
fig, ax = plt.subplots(figsize=(13.2, 6.4))
ax.set_xlim(0, 1); ax.set_ylim(0, 1); ax.axis("off")

# row A
ax.text(0.02, 0.975, "A. PIE leak: the 0x100 display chunk is recycled as a draft",
        fontsize=11, fontweight="bold", color="#1f3b5c")
yA, hA, wA, gA = 0.56, 0.34, 0.16, 0.04
xs = [0.02 + i * (wA + gA) for i in range(5)]
A = [
    ("display add", "chunk 0x100\n\"PANEL\"\nrender_entry @+0x18\n= pie + 0x1210", BLUE),
    ("display close", "free(chunk)\nScudo LIFO\n(the pointer is dropped\nfrom drafts[])", RED),
    ("draft add 256", "same chunk back\nno zeroing\nold bytes still there", GREEN),
    ("read 0 0 256", "bytes @+0x18\n= 0x...9210\n(leaked pointer)", ORANGE),
    ("leak -> base", "pie =\nleak - 0x1210\n(concrete run:\n0x7af1b4328000)", GREY),
]
for x, (t, b, c) in zip(xs, A):
    box(ax, x, yA, wA, hA, t, b, c)
for i in range(4):
    arrow(ax, xs[i] + wA + 0.004, yA + hA / 2, xs[i + 1] - 0.004, yA + hA / 2)

# row B
ax.text(0.02, 0.475, "B. UAF + arbitrary write: the 0x80 journal chunk is recycled as a draft",
        fontsize=11, fontweight="bold", color="#1f3b5c")
yB, hB, wB, gB = 0.06, 0.34, 0.133, 0.032
xs2 = [0.021 + i * (wB + gB) for i in range(6)]
B = [
    ("journal add", "chunk 0x80 \"JRNL\"\nglobal dossier -> chunk\n(index j)", BLUE),
    ("draft close j", "free(chunk)\ndossier still points\nto freed memory", RED),
    ("draft add 128", "same chunk (index d)\nLIFO reuse\nsame size class", GREEN),
    ("edit d 0 128", "forged dossier:\nJRNL, buf=board_state\nlen=cap=0x800, +0x48=0x33", ORANGE),
    ("apply 2048", "entry_check passes\nreads 0x800 bytes\ninto dossier->buf", ORANGE),
    ("board_state", "front 0x800 bytes\noverwritten\n+0x40 / +0x48 hijacked", GREY),
]
for x, (t, b, c) in zip(xs2, B):
    box(ax, x, yB, wB, hB, t, b, c, tfs=9.2, bfs=7.8)
for i in range(5):
    arrow(ax, xs2[i] + wB + 0.003, yB + hB / 2, xs2[i + 1] - 0.003, yB + hB / 2)

fig.suptitle("Chronicle: Scudo LIFO chunk reuse behind both the PIE leak and the dangling dossier", fontsize=12)
fig.tight_layout(rect=(0, 0, 1, 0.96))
fig.savefig(f"{OUT}/06-heap.png", dpi=140)
plt.close(fig)
print("saved 06-heap.png")

# ---------------- 07 SROP chain from board_state ----------------
fig, ax = plt.subplots(figsize=(13.2, 6.2))
ax.set_xlim(0, 1); ax.set_ylim(0, 1); ax.axis("off")

# left: board_state front
ax.text(0.02, 0.965, "board_state @ pie + 0xb000  (0x1050 bytes)", fontsize=11,
        fontweight="bold", color="#1f3b5c")
bx, by, bw, bh = 0.025, 0.155, 0.36, 0.71
ax.add_patch(FancyBboxPatch((bx, by), bw, bh, boxstyle="round,pad=0.006,rounding_size=0.012",
                            fc="#f8f9fa", ec="#34495e", lw=1.6))
rows = [
    ("+0x00..+0x3f", "display state / buffers", GREY),
    ("+0x40", "pie+0x30d0  mov rsp,rdx; ret", ORANGE),
    ("+0x48", "pie+0xb100  SROP chain", ORANGE),
    ("+0x50..+0x7ff", "rest of apply payload", GREY),
    ("+0x800..+0x104f", "untouched tail", GREY),
]
yy = by + bh - 0.035
for off, txt, c in rows:
    fc, ec = c
    h = 0.10
    ax.add_patch(FancyBboxPatch((bx + 0.012, yy - h), bw - 0.024, h - 0.012,
                                boxstyle="round,pad=0.004,rounding_size=0.008",
                                fc=fc, ec=ec, lw=1.2))
    ax.text(bx + 0.028, yy - 0.012 - (h - 0.012) / 2, off, ha="left", va="center",
            fontsize=8.2, fontweight="bold", color=ec, family="monospace")
    ax.text(bx + 0.142, yy - 0.012 - (h - 0.012) / 2, txt, ha="left", va="center",
            fontsize=8.0, color="#222", family="monospace")
    yy -= 0.132
ax.text(bx + bw / 2, 0.075, "show:  call [board_state+0x40](0, 0, [board_state+0x48])",
        ha="center", va="center", fontsize=8.0, color="#1f3b5c", family="monospace",
        bbox=dict(fc="#eaf2fb", ec="#3b6ea5", lw=1.0, pad=4))

# right: vertical chain
cx, cw = 0.50, 0.47
steps = [
    ("1. pivot:  mov rsp, rdx ; ret  @ pie + 0x30d0",
     "show's rdx = pie+0xb100, so rsp := chain address", ORANGE, 0.86),
    ("2. chain @ pie + 0xb100:  pop rax ; ret  @ pie + 0x30b0",
     "next qword = 15", BLUE, 0.66),
    ("3. syscall ; ret  @ pie + 0x30c0",
     "rax = 15 (rt_sigreturn) -> kernel restores the frame", BLUE, 0.46),
    ("4. SigreturnFrame (follows the gadget)",
     "rax=59  rdi=pie+0xb200 (\"/bin/sh\")  rsi=argv  rdx=0  rip=pie+0x30c0", GREEN, 0.24),
    ("5. execve(\"/bin/sh\", argv, NULL)",
     "shell on fd 0/1/2", GREEN, 0.04),
]
for title, body, c, y in steps:
    box(ax, cx, y, cw, 0.145, title, body, c, tfs=9.2, bfs=8.2)
for i in range(len(steps) - 1):
    y_top = steps[i][3]
    y_next = steps[i + 1][3] + 0.145
    arrow(ax, cx + cw / 2, y_top - 0.002, cx + cw / 2, y_next + 0.004)

fig.suptitle("Chronicle: board_state overwrite -> stack pivot -> rt_sigreturn -> execve", fontsize=12)
fig.tight_layout(rect=(0, 0, 1, 0.96))
fig.savefig(f"{OUT}/07-srop.png", dpi=140)
plt.close(fig)
print("saved 07-srop.png")
