#!/usr/bin/env python3
"""Generate analysis figures for the Understand The Flow write-up."""
import json, os, struct
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch, Rectangle
from matplotlib.colors import ListedColormap
import numpy as np
import pefile

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "assets")
os.makedirs(OUT, exist_ok=True)
plt.rcParams.update({"font.size": 9.5})

W, H = 91, 16
BLUE = ("#e8f1fb", "#3b6ea5")
RED = ("#fdecea", "#c0392b")
GREEN = ("#e9f7ef", "#1e8449")
ORANGE = ("#fef5e7", "#b9770e")
GREY = ("#f2f3f4", "#566573")
PURPLE = ("#f4ecf7", "#7d3c98")
NAVY = "#1f3b5c"

app = open(os.path.join(HERE, "appmeta.bin"), "rb").read()
final = open(os.path.join(HERE, "canvas_final.bin"), "rb").read()
stats = json.load(open(os.path.join(HERE, "order_stats.json")))
A = np.frombuffer(app, dtype=np.uint8).reshape(H, W)
F = np.frombuffer(final, dtype=np.uint8).reshape(H, W)


def box(ax, x, y, w, h, title, body, colors, tfs=9.0, bfs=7.6):
    fc, ec = colors
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.005,rounding_size=0.010",
                                fc=fc, ec=ec, lw=1.4))
    ax.text(x + w / 2, y + h - 0.028, title, ha="center", va="top", fontsize=tfs,
            fontweight="bold", color=ec)
    ax.text(x + w / 2, y + h * 0.38, body, ha="center", va="center", fontsize=bfs, color="#222")


def arrow(ax, x1, y1, x2, y2, color="#444", rad=0.0, lw=1.3):
    ax.add_patch(FancyArrowPatch((x1, y1), (x2, y2), arrowstyle="-|>", mutation_scale=13,
                                 lw=lw, color=color, shrinkA=1, shrinkB=1,
                                 connectionstyle=f"arc3,rad={rad}"))


# ---------------- 02 sections + appmeta ----------------
pe = pefile.PE(os.path.join(HERE, "dist", "BOOTX64.EFI"))
secs = [(s.Name.rstrip(b"\0").decode(), s.get_entropy(), s.Characteristics & 0x20000000)
        for s in pe.sections if s.SizeOfRawData]
fig = plt.figure(figsize=(14.4, 6.2))
gs = fig.add_gridspec(1, 2, width_ratios=[1.05, 1.15], wspace=0.16)
ax = fig.add_subplot(gs[0])
names = [x[0] for x in secs]
ents = [x[1] for x in secs]
cols = ["#c0392b" if e > 7.0 and c else ("#e67e22" if c else "#95a5a6") for _, e, c in secs]
y = np.arange(len(names))[::-1]
ax.barh(y, ents, color=cols, edgecolor="#333", lw=0.5)
ax.set_yticks(y)
ax.set_yticklabels(names, family="monospace")
ax.set_xlim(0, 8.3)
ax.axvline(7.0, color="#c0392b", ls="--", lw=1.0)
ax.text(7.05, len(names) - 1.4, "packed /\nencrypted", color="#c0392b", fontsize=7.8, va="top")
ax.set_xlabel("Shannon entropy (bits / byte)")
ax.set_title("PE sections: three encrypted code sections", color=NAVY, fontsize=10.5)
for yy, e in zip(y, ents):
    ax.text(e + 0.08, yy, "%.2f" % e, va="center", fontsize=7.5, color="#333")
ax.grid(axis="x", alpha=0.25)

ax2 = fig.add_subplot(gs[1])
im = ax2.imshow(A, cmap="magma", aspect="auto", interpolation="nearest", vmin=0, vmax=255)
ax2.set_title("appmeta = 0x5b0 bytes = 91 x 16 canvas (initial state)", color=NAVY, fontsize=10.5)
ax2.set_xlabel("column (0..90)")
ax2.set_ylabel("row (0..15)")
ax2.set_xticks([0, 20, 40, 60, 80, 90])
ax2.set_yticks([0, 4, 8, 12, 15])
cb = fig.colorbar(im, ax=ax2, fraction=0.035, pad=0.02)
cb.set_label("byte value")
ax2.text(0.02, 0.04, "printable: 0.367", transform=ax2.transAxes, color="white", fontsize=9,
         bbox=dict(fc="#111", ec="#888", alpha=0.8, pad=3))
fig.suptitle("Understand The Flow: BOOTX64.EFI is a small UEFI app with an encrypted canvas VM",
             fontsize=12.5)
fig.subplots_adjust(left=0.08, right=0.97, top=0.86, bottom=0.12)
fig.savefig(os.path.join(OUT, "02-sections.png"), dpi=140)
plt.close(fig)
print("saved 02-sections.png")


# ---------------- 03 traversal path ----------------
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


passes = [("pass 1: row by row, left to right", row_major()),
          ("pass 2: column by column, bottom to top", col_bottom_up()),
          ("pass 3: clockwise spiral inward from top-left", spiral_cw())]
fig, axes = plt.subplots(3, 1, figsize=(14.0, 7.0))
for ax, (title, order) in zip(axes, passes):
    grid = np.zeros((H, W), dtype=np.int32)
    for k, cell in enumerate(order):
        grid[cell // W, cell % W] = k
    im = ax.imshow(grid, cmap="viridis", aspect="auto", interpolation="nearest")
    ax.set_title(title + "  (1456 cells)", color=NAVY, fontsize=10.2, loc="left")
    ax.set_yticks([0, 7, 15])
    ax.set_yticklabels(["row 0", "row 7", "row 15"])
    ax.set_xticks([0, 22, 45, 68, 90])
    ax.set_xticklabels(["0", "22", "45", "68", "90"])
    ax.set_ylabel("canvas")
    # start marker
    sr, sc = order[0] // W, order[0] % W
    ax.plot(sc, sr, marker="o", ms=7, mfc="white", mec="#c0392b", mew=1.8)
    ax.text(sc + 1.5, sr + (1.6 if sr < 8 else -2.2), "start", color="white", fontsize=8,
            fontweight="bold", bbox=dict(fc="#c0392b", ec="none", alpha=0.85, pad=2))
axes[-1].set_xlabel("column (0..90)")
fig.suptitle("README path: three passes over the 91 x 16 canvas, 4368 records in total", fontsize=12.2)
fig.subplots_adjust(left=0.06, right=0.95, top=0.90, bottom=0.08, hspace=0.55)
fig.savefig(os.path.join(OUT, "03-path.png"), dpi=140)
plt.close(fig)
print("saved 03-path.png")


# ---------------- 04 final canvas ----------------
lines = ["".join(chr(b) for b in final[r * W:(r + 1) * W]) for r in range(H)]
fig = plt.figure(figsize=(14.6, 7.0))
gs = fig.add_gridspec(1, 2, width_ratios=[2.45, 1.0], wspace=0.08)
ax = fig.add_subplot(gs[0])
ax.set_xlim(0, 1)
ax.set_ylim(0, 1)
ax.axis("off")
ax.add_patch(Rectangle((0, 0), 1, 1, transform=ax.transAxes, fc="#0d1117", ec="none", zorder=0))
ax.text(0.015, 0.955, "\n".join(lines), family="DejaVu Sans Mono", fontsize=8.8,
        color="#e6edf3", va="top", ha="left", linespacing=1.16, zorder=2)
ax.set_title("Recovered canvas: every byte is printable, the art is FLAG{CANVAS}",
             color=NAVY, fontsize=10.8, loc="left")
ax2 = fig.add_subplot(gs[1])
# printable map: 1 for 32..126, 0 otherwise
pm = ((F >= 32) & (F < 127)).astype(int)
ax2.imshow(pm, cmap=ListedColormap(["#c0392b", "#1e8449"]), aspect="auto", interpolation="nearest", vmin=0, vmax=1)
ax2.set_title("printable-byte map", color=NAVY, fontsize=10.4)
ax2.set_xlabel("column")
ax2.set_ylabel("row")
ax2.set_xticks([0, 45, 90])
ax2.set_yticks([0, 4, 8, 12, 15])
ax2.text(0.5, -0.18, "1456 / 1456 cells = 1.000", transform=ax2.transAxes,
         ha="center", fontsize=10, color="#1e8449", fontweight="bold")
fig.suptitle("Final 91 x 16 canvas after replaying the decoded record stream", fontsize=12.2)
fig.subplots_adjust(left=0.025, right=0.97, top=0.86, bottom=0.14)
fig.savefig(os.path.join(OUT, "04-canvas.png"), dpi=140)
plt.close(fig)
print("saved 04-canvas.png")


# ---------------- 05 ordering score ----------------
variants = ["correct", "row-major x3", "column-major x3", "spiral x3", "reversed passes",
            "spiral, row, column"]
labels = ["correct\npath", "row-major\nx3", "column-major\nx3", "spiral\nx3", "reversed\npasses",
          "spiral,\nrow, col"]
vals = [stats[k] for k in variants]
shuf = [stats[k] for k in sorted(stats) if k.startswith("shuffle")]
fig, ax = plt.subplots(figsize=(11.8, 5.8))
colors = ["#1e8449"] + ["#c0392b"] * 5
bars = ax.bar(range(len(vals)), vals, color=colors, edgecolor="#333", lw=0.7, width=0.62)
for i, v in enumerate(vals):
    ax.text(i, v + 0.025, "%.3f" % v, ha="center", fontsize=9, fontweight="bold", color="#222")
for i, v in enumerate(shuf):
    x = 0.55 + (i % 6) * 0.17 + (i // 6) * 0.08
    ax.plot(x, v, marker="o", ms=5, color="#e67e22", alpha=0.85,
            label="random shuffles" if i == 0 else None)
ax.axhline(sum(shuf) / len(shuf), color="#e67e22", ls="--", lw=1.2,
           label="shuffle mean = %.3f" % (sum(shuf) / len(shuf)))
ax.axhline(stats["correct"], color="#1e8449", ls=":", lw=1.2)
ax.set_xticks(range(len(vals)))
ax.set_xticklabels(labels)
ax.set_ylim(0, 1.12)
ax.set_ylabel("printable bytes / 1456")
ax.set_title("Ordering matters: the same records only produce clean text on the README path",
             color=NAVY, fontsize=11.2)
ax.grid(axis="y", alpha=0.25)
ax.legend(loc="upper right", fontsize=8.2)
ax.text(0.01, 0.965, "correct = 1.000; wrong variants 0.35..0.38; 12 shuffles mean 0.372",
        transform=ax.transAxes, fontsize=8.4, color="#333")
fig.tight_layout()
fig.savefig(os.path.join(OUT, "05-order.png"), dpi=140)
plt.close(fig)
print("saved 05-order.png")


# ---------------- 06 VM pipeline ----------------
fig, ax = plt.subplots(figsize=(14.6, 8.0))
ax.set_xlim(0, 1)
ax.set_ylim(0, 1)
ax.axis("off")
ax.text(0.02, 0.975, "Understand The Flow: from encrypted UEFI sections to the 91 x 16 canvas",
        fontsize=12.5, fontweight="bold", color=NAVY)
# left: image
box(ax, 0.02, 0.56, 0.27, 0.32, "BOOTX64.EFI (17,920 bytes)",
    ".text       state machine + AES helpers\n"
    "sysconf     encrypted code (AES)\n"
    "appinit     encrypted code (AES)\n"
    "corelib     encrypted code (AES)\n"
    "appmeta     0x5b0 bytes = 91 x 16\n"
    ".rdata      AES S-box at 0x71c0", BLUE, tfs=9.2, bfs=7.4)
box(ax, 0.02, 0.18, 0.27, 0.28, "QEMU + OVMF + gdb",
    "run the EFI app\n"
    "break after the section decryptor\n"
    "dump sysconf / appinit / corelib\n"
    "read the VM handlers and record format", PURPLE, tfs=9.2, bfs=7.4)
arrow(ax, 0.155, 0.56, 0.155, 0.47, color="#7d3c98", lw=1.6)
# middle: VM
box(ax, 0.35, 0.56, 0.31, 0.32, "canvas VM (base64 program)",
    "for each record i:/n"
    "  cell = path[i]\n"
    "  canvas[cell] ^= sum(4 neighbours)\n"
    "  canvas[cell] ^= i & 0xff      (draw index)\n"
    "  apply stencil at cell\n"
    "  emit record", GREEN, tfs=9.2, bfs=7.5)
arrow(ax, 0.29, 0.72, 0.35, 0.72, color="#1e8449", lw=1.6)
# right: canvas
box(ax, 0.72, 0.56, 0.26, 0.32, "canvas 91 x 16 = 1456 cells",
    "starts as appmeta at 0xb000\n"
    "printable before: 0.367\n"
    "after 4368 records: 1.000\n\n"
    "art: F L A G { C A N V A S }", ORANGE, tfs=9.2, bfs=7.5)
arrow(ax, 0.66, 0.72, 0.72, 0.72, color="#b9770e", lw=1.6)
# bottom: passes
ax.text(0.35, 0.49, "README path (three passes, 1456 cells each)", fontsize=10.2,
        fontweight="bold", color=NAVY)
box(ax, 0.35, 0.16, 0.095, 0.25, "pass 1",
    "row by row\nleft to right\ntop to bottom\n\n1456 cells", BLUE, tfs=8.6, bfs=7.4)
box(ax, 0.462, 0.16, 0.095, 0.25, "pass 2",
    "column by\ncolumn\nbottom to top\n\n1456 cells", BLUE, tfs=8.6, bfs=7.4)
box(ax, 0.574, 0.16, 0.095, 0.25, "pass 3",
    "clockwise\nspiral inward\nfrom top-left\n\n1456 cells", BLUE, tfs=8.6, bfs=7.4)
arrow(ax, 0.505, 0.40, 0.505, 0.56, color="#3b6ea5", lw=1.5)
arrow(ax, 0.79, 0.56, 0.79, 0.47, color="#b9770e", lw=1.5)
box(ax, 0.72, 0.16, 0.26, 0.26, "final check",
    "printable = 1456 / 1456 = 1.000\n"
    "FLAG{CANVAS}\n"
    "wrong orders: about 0.37", RED, tfs=9.0, bfs=8.0)
# small side note
ax.text(0.02, 0.09,
        "The three code sections are high-entropy AES blobs; .rdata carries the S-box and round constants. "
        "The VM never prints the canvas, so the only output is the art itself.",
        fontsize=8.0, color="#444")
fig.tight_layout()
fig.savefig(os.path.join(OUT, "06-vm.png"), dpi=140)
plt.close(fig)
print("saved 06-vm.png")
