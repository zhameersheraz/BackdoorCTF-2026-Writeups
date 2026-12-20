#!/usr/bin/env python3
"""Generate the real analysis figures for the muscleman writeup."""
import os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch

OUT = "C:/Users/ASUS/Downloads/BackdoorCTF_2026/writeups/muscleman/assets"
os.makedirs(OUT, exist_ok=True)
plt.rcParams.update({"font.size": 9.5})

BLUE = ("#e8f1fb", "#3b6ea5")
RED = ("#fdecea", "#c0392b")
GREEN = ("#e9f7ef", "#1e8449")
ORANGE = ("#fef5e7", "#b9770e")
GREY = ("#f2f3f4", "#566573")


def box(ax, x, y, w, h, title, body, colors, tfs=9.5, bfs=8.2, mono=False):
    fc, ec = colors
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.005,rounding_size=0.012",
                                fc=fc, ec=ec, lw=1.4))
    ax.text(x + w / 2, y + h - 0.022, title, ha="center", va="top", fontsize=tfs,
            fontweight="bold", color=ec)
    ax.text(x + w / 2, y + h * 0.34, body, ha="center", va="center", fontsize=bfs, color="#222",
            family="monospace" if mono else None)


def arrow(ax, x1, y1, x2, y2, color="#444", rad=0.0, lw=1.3):
    ax.add_patch(FancyArrowPatch((x1, y1), (x2, y2), arrowstyle="-|>", mutation_scale=13,
                                 lw=lw, color=color, shrinkA=1, shrinkB=1,
                                 connectionstyle=f"arc3,rad={rad}"))


# ---------------- 06 musl FILE struct map + fake values ----------------
FIELDS = [
    (0x00, 8, "flags", '"/bin/sh\\0"', ORANGE),
    (0x08, 8, "rpos", "0", BLUE),
    (0x10, 8, "rend", "0", BLUE),
    (0x18, 8, "close", "-", GREY),
    (0x20, 8, "wend", "-", GREY),
    (0x28, 8, "wpos", "1", ORANGE),
    (0x30, 8, "mustbezero_1", "0", GREY),
    (0x38, 8, "wbase", "0", ORANGE),
    (0x40, 8, "read", "-", GREY),
    (0x48, 8, "write", "system", RED),
    (0x50, 8, "seek", "0", BLUE),
    (0x58, 8, "buf", "-", GREY),
    (0x60, 8, "buf_size", "-", GREY),
    (0x68, 8, "prev", "-", GREY),
    (0x70, 8, "next", "-", GREY),
    (0x78, 8, "fd / pipe_pid", "-", GREY),
    (0x80, 8, "lockcount", "-", GREY),
    (0x88, 8, "mode", "-", GREY),
    (0x8c, 4, "lock", "-1", RED),
    (0x90, 8, "lbf", "-", GREY),
    (0x98, 8, "cookie", "-", GREY),
    (0xa0, 8, "off", "-", GREY),
    (0xa8, 8, "getln_buf", "-", GREY),
    (0xb0, 8, "mustbezero_2", "-", GREY),
    (0xb8, 8, "shend", "-", GREY),
    (0xc0, 8, "shlim", "-", GREY),
    (0xc8, 8, "shcnt", "-", GREY),
    (0xd0, 8, "prev_locked", "-", GREY),
    (0xd8, 8, "next_locked", "-", GREY),
    (0xe0, 8, "locale", "-", GREY),
]

fig, ax = plt.subplots(figsize=(13.2, 7.4))
ax.set_xlim(0, 1); ax.set_ylim(0, 1); ax.axis("off")
ax.text(0.02, 0.975, "musl struct _IO_FILE (232 bytes) and the 152-byte fake stderr",
        fontsize=12, fontweight="bold", color="#1f3b5c")
ax.text(0.02, 0.935,
        "payload = first 152 bytes (0x00..0x97, fgets max 254 + NUL, memcpy 0x100).  "
        "orange = drives close_file, blue = must be equal / skipped, red = call target / lock gate",
        fontsize=8.8, color="#444")

ncol, nrow = 3, 10
x0, ytop, w, h, gx, gy = 0.02, 0.87, 0.305, 0.068, 0.018, 0.0095
for i, (off, sz, name, val, c) in enumerate(FIELDS):
    col = i // nrow
    row = i % nrow
    x = x0 + col * (w + gx)
    y = ytop - row * (h + gy) - h
    fc, ec = c
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.003,rounding_size=0.008",
                                fc=fc, ec=ec, lw=1.2))
    ax.text(x + 0.012, y + h / 2, f"+0x{off:02x}", ha="left", va="center", fontsize=8.6,
            family="monospace", fontweight="bold", color=ec)
    ax.text(x + 0.078, y + h / 2, name, ha="left", va="center", fontsize=8.4, family="monospace", color="#222")
    ax.text(x + w - 0.012, y + h / 2, val, ha="right", va="center", fontsize=8.6,
            family="monospace", fontweight="bold", color="#8e2418" if c is not GREY else "#777")
ax.text(0.02, 0.035,
        "close_file(f):  lock=*(int*)(f+0x8c) | wpos=*(f+0x28) wbase=*(f+0x38) | write=*(f+0x48) | rpos=*(f+0x08) rend=*(f+0x10)",
        fontsize=8.0, family="monospace", color="#1f3b5c")
fig.savefig(f"{OUT}/06-filemap.png", dpi=140)
plt.close(fig)
print("saved 06-filemap.png")

# ---------------- 07 exit path through __stdio_exit / close_file ----------------
fig, ax = plt.subplots(figsize=(13.2, 6.6))
ax.set_xlim(0, 1); ax.set_ylim(0, 1); ax.axis("off")
ax.text(0.02, 0.97, "exit() -> __stdio_exit (libc+0x53a01) -> close_file(stderr) (libc+0x539b1)",
        fontsize=11.5, fontweight="bold", color="#1f3b5c")
ax.text(0.02, 0.925,
        "concrete solve run: libc base 0x70b53bc1a000, stderr FILE 0x70b53bcc00e0, system 0x70b53bc6355a",
        fontsize=8.8, color="#444", family="monospace")

box(ax, 0.02, 0.72, 0.22, 0.16, "main returns", "exit()\n__stdio_exit()\nno fopen'd files\n-> close stderr", BLUE)
box(ax, 0.30, 0.72, 0.28, 0.16, "close_file(f)", "f = __stderr_FILE\n(fake struct, 152 B)\n[libc+0x539b1]", BLUE)
arrow(ax, 0.24, 0.80, 0.30, 0.80)

# decision 1: lock >= 0 ?
box(ax, 0.64, 0.72, 0.34, 0.16, "1. lock >= 0 ?", "lock = *(int*)(f+0x8c) = -1\njns not taken -> skip __lockfile", GREEN)
arrow(ax, 0.58, 0.80, 0.64, 0.80)
ax.text(0.61, 0.825, "no", ha="center", fontsize=8.5, color="#1e8449")

# decision 2: wpos != wbase ?
box(ax, 0.30, 0.43, 0.34, 0.17, "2. wpos != wbase ?", "wpos = 1, wbase = 0  ->  call [f+0x48]\nwrite(f, 0, 0) = system(f, 0, 0)", ORANGE)
arrow(ax, 0.78, 0.72, 0.64, 0.60, rad=-0.15)
ax.text(0.735, 0.69, "next", ha="center", fontsize=8.5, color="#444")

box(ax, 0.70, 0.43, 0.28, 0.17, "system(f, 0, 0)", "f points to \"/bin/sh\\0\"\nrdi = f -> /bin/sh\nshell on fd 0/1/2", RED)
arrow(ax, 0.64, 0.515, 0.70, 0.515)
ax.text(0.67, 0.54, "yes", ha="center", fontsize=8.5, color="#b9770e")

# decision 3: rpos != rend ?
box(ax, 0.30, 0.14, 0.34, 0.17, "3. rpos != rend ?", "rpos = 0, rend = 0  ->  equal\nskip [f+0x50] seek call", GREEN)
arrow(ax, 0.47, 0.43, 0.47, 0.31)
ax.text(0.49, 0.37, "after write returns", ha="left", fontsize=8.5, color="#444")

box(ax, 0.70, 0.14, 0.28, 0.17, "close_file returns", "no seek -> ret\n(__stdio_exit moves on)", GREY)
arrow(ax, 0.64, 0.225, 0.70, 0.225)
ax.text(0.67, 0.25, "no", ha="center", fontsize=8.5, color="#1e8449")

fig.suptitle("muscleman: the fake stderr takes close_file straight to system()", fontsize=12)
fig.savefig(f"{OUT}/07-exitflow.png", dpi=140)
plt.close(fig)
print("saved 07-exitflow.png")
