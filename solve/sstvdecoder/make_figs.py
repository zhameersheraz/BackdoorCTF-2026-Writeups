#!/usr/bin/env python3
"""Generate the real analysis figures for the sstvDecoder writeup.

Reads leak_trace.json (from the actual remote solve run) so the binary-search
plot and all leaked numbers are real, not mocked.
"""
import os, json
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch, Rectangle

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "assets")
os.makedirs(OUT, exist_ok=True)
plt.rcParams.update({"font.size": 9.5})

BLUE = ("#e8f1fb", "#3b6ea5")
RED = ("#fdecea", "#c0392b")
GREEN = ("#e9f7ef", "#1e8449")
ORANGE = ("#fef5e7", "#b9770e")
GREY = ("#f2f3f4", "#566573")
PURPLE = ("#f4ecf7", "#7d3c98")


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


D = json.load(open(os.path.join(HERE, "leak_trace.json")))
K, H, P, LIBC = D["K"], D["H"], D["P"], D["libc"]
F, B, TARGET = D["F"], D["B"], D["target"]
WORDS = D["words"]
TRACE = D["trace"]

# ---------------- 06 VIS-bit oracle + real binary search ----------------
fig = plt.figure(figsize=(14.6, 7.2))
gs = fig.add_gridspec(1, 2, width_ratios=[1.30, 1.0], wspace=0.14)
axL = fig.add_subplot(gs[0])
axL.set_xlim(0, 1); axL.set_ylim(0, 1); axL.axis("off")
axL.set_title("Crafted WAV + fake chunk inside B1 (stage 1, data_off = 0x260 + 2j)",
              fontsize=10.2, color="#1f3b5c", pad=8)

bx, by, bw, bh = 0.03, 0.80, 0.94, 0.095
axL.add_patch(Rectangle((bx, by), bw, bh, fc="#f8f9fa", ec="#34495e", lw=1.4))
axL.text(bx + bw / 2, by + bh + 0.030, "B1 data buffer (0x640 bytes, slot1 size = 0x640)",
         ha="center", fontsize=8.4, color="#34495e")
segs = [(0.00, 0.28, "RIFF header", GREY),
        (0.28, 0.44, "leader\n1900 Hz", GREEN),
        (0.44, 0.77, "samples ...", GREY),
        (0.77, 0.955, "VIS windows\n320..424", ORANGE),
        (0.955, 1.00, "", GREY)]
for a, b, txt, c in segs:
    fc, ec = c
    axL.add_patch(Rectangle((bx + a * bw, by + 0.012), (b - a) * bw, bh - 0.024,
                            fc=fc, ec=ec, lw=1.1))
    if txt:
        axL.text(bx + (a + b) / 2 * bw, by + bh / 2, txt, ha="center", va="center",
                 fontsize=7.4, color="#222")
axL.add_patch(Rectangle((bx + 0.928 * bw, by - 0.010), 0.027 * bw, bh + 0.020,
                        fc="none", ec="#c0392b", lw=2.0))
axL.annotate("bit 6 window: samples 410..424", (bx + 0.94 * bw, by + bh + 0.004),
             xytext=(0.58, 0.965), fontsize=8.0, color="#c0392b",
             arrowprops=dict(arrowstyle="->", color="#c0392b", lw=1.2))

# zoom grid of the 15 window samples
gy, gh, gx0, gw = 0.385, 0.165, 0.035, 0.93
cw = gw / 15
for p in range(15):
    if p <= 9:
        c, txt, ec_txt = GREY, "tune", "#566573"
    elif p == 10:
        c, txt, ec_txt = RED, "0x31", "#c0392b"
    elif p <= 13:
        c, txt, ec_txt = RED, "0", "#c0392b"
    else:
        c, txt, ec_txt = ORANGE, "X", "#b9770e"
    fc, ec = c
    axL.add_patch(Rectangle((gx0 + p * cw, gy), cw * 0.96, gh, fc=fc, ec=ec, lw=1.2))
    axL.text(gx0 + (p + 0.5) * cw, gy + gh - 0.012, "%d" % p, ha="center", va="top",
             fontsize=6.8, color="#555")
    axL.text(gx0 + (p + 0.5) * cw, gy + gh * 0.36, txt, ha="center", va="center",
             fontsize=7.0 if p not in (10, 14) else 8.0, fontweight="bold",
             color=ec_txt)
axL.text(gx0 + gw / 2, gy - 0.030,
         "window positions 0..9 = free tuning samples; 10..13 = fake chunk size field "
         "(0x31 stage 1 / 0x421 stage 2); 14 = leaked word X",
         ha="center", fontsize=7.4, color="#333")
axL.text(gx0 + gw / 2, gy - 0.060,
         "free(X) accepts the fake chunk and writes its fd at X (tcache next or unsorted fd)",
         ha="center", fontsize=7.4, color="#c0392b")

lines = [
    ("stage 1: X = H+0xa60 (B1+0x5b0);  free(X) -> tcache fd = base>>12", "#1f3b5c"),
    ("stage 2: X = H+0x450 (T fd);        free(T) -> unsorted fd = libc+0x204b20", "#1f3b5c"),
    ("tune: goertzel(1100) > goertzel(1300)  iff  X > T;  vis = 64*bit6", "#1e8449"),
    ("bits 0..5 are zero samples -> vis prints 0 or 64; 16 queries = one 16-bit word", "#566573"),
]
yy = 0.255
for txt, col in lines:
    axL.text(0.035, yy, txt, fontsize=7.8, color=col, family="monospace")
    yy -= 0.048
axL.text(0.035, 0.035, "binary search on T (lo=-32768, hi=32767): 96 queries total for K and P",
         fontsize=8.4, color="#111", fontweight="bold")

# right: real thresholds T converging to each leaked word
axR = fig.add_subplot(gs[1])
axR.set_title("Real solve run: query threshold T vs query #", fontsize=10.2, color="#1f3b5c")
palette = {"K": ["#1f4e79", "#2e86c1", "#5dade2"], "P": ["#b9770e", "#d35400", "#e67e22"]}
markers = {"K": ["o", "s", "^"], "P": ["o", "s", "^"]}
for stage, key in ((1, "K"), (2, "P")):
    for w in range(3):
        ts = [x for x in TRACE if x["stage"] == stage and x["word"] == w]
        xs = list(range(1, len(ts) + 1))
        ys = [t["T"] for t in ts]
        axR.plot(xs, ys, marker=markers[key][w], ms=3.6, lw=1.3, alpha=0.9,
                 color=palette[key][w], label="%s word %d = %#06x" % (key, w, WORDS[key][w]))
axR.axhline(0, color="#bbb", lw=0.8)
axR.set_xlabel("query #")
axR.set_ylabel("threshold T (signed 16-bit)")
axR.set_xticks(range(1, 17))
axR.set_ylim(-46000, 46000)
axR.grid(alpha=0.3)
axR.legend(loc="lower center", fontsize=6.9, framealpha=0.95, ncol=3, columnspacing=0.9)
axR.text(0.02, 0.98,
         "K = %#x -> H = %#x\nP = %#x -> libc = %#x" % (K, H, P, LIBC),
         transform=axR.transAxes, ha="left", va="top", fontsize=7.6, family="monospace",
         bbox=dict(fc="#fbfcfc", ec="#95a5a6", lw=0.9, pad=4))

fig.suptitle("sstvDecoder: the SSTV VIS bit 6 is a comparison oracle on 16-bit memory words",
             fontsize=12)
fig.subplots_adjust(left=0.02, right=0.985, top=0.88, bottom=0.08, wspace=0.16)
fig.savefig(os.path.join(OUT, "06-vis-oracle.png"), dpi=140)
plt.close(fig)
print("saved 06-vis-oracle.png")

# ---------------- 07 heap layout: stage 1 + stage 2 leaks ----------------
fig, ax = plt.subplots(figsize=(14.2, 9.4))
ax.set_xlim(0, 1); ax.set_ylim(0, 1); ax.axis("off")

# ---- row A ----
ax.text(0.02, 0.975, "A. Stage 1: zero-init notes overflow redirects slot2->data into B1, "
        "then a fake 0x30 chunk leaks base>>12",
        fontsize=10.4, fontweight="bold", color="#1f3b5c")
yA, hA = 0.765, 0.165
chunksA = [
    (0.02, 0.085, "struct0", "0x50\n@H-0x10", BLUE),
    (0.115, 0.155, "data0", "0x410\nuser H+0x50", GREY),
    (0.28, 0.085, "struct1", "0x50\nuser H+0x460", BLUE),
    (0.375, 0.31, "B1 (slot1 data)", "0x650  user H+0x4b0  size 0x640", GREEN),
    (0.695, 0.085, "struct2", "0x50\nuser H+0xb00", BLUE),
    (0.79, 0.075, "data2", "0x30\nuser H+0xb50", ORANGE),
    (0.875, 0.10, "top", "H+0xb70", GREY),
]
for x, w, t, b, c in chunksA:
    box(ax, x, yA, w, hA, t, b, c, tfs=8.3, bfs=6.9)
fx = 0.375 + 0.31 * (0x5a0 / 0x640)
ax.add_patch(Rectangle((fx, yA + 0.012), 0.31 * (0x70 / 0x640), hA - 0.024,
                       fc="#fdecea", ec="#c0392b", lw=1.6, ls="--"))
ax.text(fx + 0.31 * (0x38 / 0x640), yA + hA / 2, "X", ha="center", va="center",
        fontsize=8.5, fontweight="bold", color="#c0392b")
ax.annotate("", (fx + 0.005, yA + 0.01), xytext=(fx + 0.02, 0.712),
            arrowprops=dict(arrowstyle="->", color="#c0392b", lw=1.2))
ax.text(0.02, 0.715,
        "notes overflow len 0x698 + NUL from struct1+0x28 (H+0x488) to struct2+0x20 (H+0xb20): "
        "slot2->data 0x...b50 -> 0x...a60 (B1+0x5b0 = X)",
        fontsize=7.8, color="#b9770e", family="monospace")
ax.text(0.02, 0.675,
        "fake chunk header @X-0x10 (size 0x31) is written by the WAV window samples; "
        "unload slot2 frees X -> tcache 0x30 fd @X = X>>12 = base>>12",
        fontsize=7.8, color="#c0392b", family="monospace")
ax.text(0.02, 0.635,
        "convert slot1 reads bit 6 window at X -> K = %#x -> H = %#x" % (K, H),
        fontsize=7.8, color="#111", family="monospace")

# ---- row B ----
ax.text(0.02, 0.565, "B. Stage 2: slot1->data = H+0x50, fake T = 0x420 chunk @H+0x440, "
        "free(T) puts libc+0x204b20 at H+0x450",
        fontsize=10.4, fontweight="bold", color="#1f3b5c")
ax.text(0.02, 0.522,
        "LC3 notes 0x6a0: repair B1 header, 0x21 @H+0x868, 0x21 @H+0x888, 0x421 @H+0x8a8, "
        "struct2 hdr, slot2->data = H+0x450",
        fontsize=7.6, color="#b9770e", family="monospace")
ax.text(0.02, 0.490,
        "LC5 notes 0x460: data0 size 0x411 @H+0x48, T size 0x421 @H+0x448, "
        "struct1->data = H+0x50 @H+0x480",
        fontsize=7.6, color="#b9770e", family="monospace")
ax.text(0.02, 0.445,
        "T: fake 0x420 chunk @H+0x440, size 0x421 @H+0x448; "
        "next fake chunks 0x21 @H+0x868 and 0x21 @H+0x888",
        fontsize=7.7, color="#c0392b", family="monospace")
ax.text(0.02, 0.412,
        "LC6 unload2: free(T) -> unsorted, fd = bk = libc+0x204b20 @H+0x450/H+0x458; "
        "struct2 -> tcache 0x50",
        fontsize=7.7, color="#1f3b5c", family="monospace")
yB, hB = 0.17, 0.165
chunksB = [
    (0.02, 0.155, "data0", "0x410  user H+0x50\nslot1->data", GREY),
    (0.185, 0.085, "struct1", "0x50\nuser H+0x460", BLUE),
    (0.28, 0.37, "", "", GREEN),
    (0.66, 0.085, "struct2", "0x50\nuser H+0xb00", BLUE),
    (0.755, 0.075, "data2", "0x30\nuser H+0xb50", ORANGE),
    (0.84, 0.10, "top", "H+0xb70", GREY),
]
for x, w, t, b, c in chunksB:
    if t:
        box(ax, x, yB, w, hB, t, b, c, tfs=8.3, bfs=6.9)
    else:
        fc, ec = c
        ax.add_patch(FancyBboxPatch((x, yB), w, hB, boxstyle="round,pad=0.005,rounding_size=0.010",
                                    fc=fc, ec=ec, lw=1.4))
        ax.text(x + w * 0.80, yB + hB - 0.030, "B1 region", ha="center", va="top",
                fontsize=8.3, fontweight="bold", color=ec)
        ax.text(x + w * 0.80, yB + hB * 0.36, "0x650 orphaned\nH+0x4a0..H+0xaf0", ha="center",
                va="center", fontsize=6.9, color="#222")
tx0 = 0.02 + 0.155 * ((0x440 - 0x40) / 0x410)
tx1 = 0.28 + 0.37 * ((0x860 - 0x4a0) / 0x650)
ax.add_patch(Rectangle((tx0, yB + 0.012), tx1 - tx0, hB - 0.024,
                       fc="none", ec="#c0392b", lw=2.0, ls="--"))
ax.annotate("", (tx0 + 0.015, yB + hB + 0.005), xytext=(tx0 + 0.06, 0.402),
            arrowprops=dict(arrowstyle="->", color="#c0392b", lw=1.2))
ax.annotate("", (tx0 + 0.02, yB + 0.04), xytext=(0.06, 0.402),
            arrowprops=dict(arrowstyle="->", color="#1f3b5c", lw=1.2))
ax.text(0.02, 0.085,
        "query: unload0 / upload0(0x400) + convert slot1 -> sample 424 @ H+0x450 = unsorted fd -> "
        "P = %#x -> libc = %#x" % (P, LIBC),
        fontsize=7.9, color="#111", family="monospace")
ax.text(0.98, 0.040, "offsets relative to H = struct0 = heap_base + 0x2a0",
        ha="right", fontsize=7.2, color="#777", style="italic")

fig.suptitle("sstvDecoder: both leaks come from chunk headers written inside the WAV sample buffer",
             fontsize=12)
fig.subplots_adjust(left=0.01, right=0.99, top=0.93, bottom=0.01)
fig.savefig(os.path.join(OUT, "07-heap-leaks.png"), dpi=140)
plt.close(fig)
print("saved 07-heap-leaks.png")

# ---------------- 08 stage 3: tcache poisoning + Region B ----------------
fig = plt.figure(figsize=(14.2, 8.8))
gs = fig.add_gridspec(3, 2, height_ratios=[1.0, 1.0, 1.45], hspace=0.28, wspace=0.10)
axT1 = fig.add_subplot(gs[0, :])
axT1.set_xlim(0, 1); axT1.set_ylim(0, 1); axT1.axis("off")
axT1.set_title("Stage 3: free the right chunks, poison struct2->fd with the notes overflow, pop _IO_list_all",
               fontsize=10.2, fontweight="bold", color="#1f3b5c", pad=8)
stepsA = [
    ("A  up2 0x410", "takes T (0x420)\nrepairs struct1\nand B1 headers", BLUE),
    ("B  unload 1", "frees H+0x50\n(0x410 tcache)\nstruct1 -> tc 0x50", RED),
    ("C  up1 0x1000", "Region B at\nB = H+0xb80\n(fake FILE etc.)", GREEN),
    ("D  unload 2", "frees T -> unsorted\nstruct2 -> tc 0x50", RED),
    ("D2 up2 0x48", "splits T:\ndata = X = H+0x450", ORANGE),
]
for i, (t, b, c) in enumerate(stepsA):
    x = 0.015 + i * 0.198
    box(axT1, x, 0.10, 0.18, 0.72, t, b, c, tfs=8.4, bfs=7.4)
    if i < len(stepsA) - 1:
        arrow(axT1, x + 0.181, 0.46, x + 0.197, 0.46)

axT2 = fig.add_subplot(gs[1, :])
axT2.set_xlim(0, 1); axT2.set_ylim(0, 1); axT2.axis("off")
stepsB = [
    ("E  unload 2", "frees X + struct2\ntc 0x50 = [X, st2]\ncount 2", ORANGE),
    ("F  unload 0", "frees data0 + H\ntc 0x50 = [H, st2, X]\nhead = H, count 3", ORANGE),
    ("G  up0 0x400", "pops H + data0\nnotes 0xae0 poisons\nst2->fd @H+0xb00", PURPLE),
    ("H  up2 0x48", "struct=st2, data=target\nwrites 0x48 bytes at\nlibc+0x2054c0", PURPLE),
]
for i, (t, b, c) in enumerate(stepsB):
    x = 0.015 + i * 0.152
    box(axT2, x, 0.10, 0.138, 0.78, t, b, c, tfs=8.0, bfs=7.0)
    if i < len(stepsB) - 1:
        arrow(axT2, x + 0.139, 0.49, x + 0.151, 0.49)
eq = FancyBboxPatch((0.635, 0.12), 0.35, 0.74, boxstyle="round,pad=0.006,rounding_size=0.012",
                    fc="#f4ecf7", ec="#7d3c98", lw=1.3)
axT2.add_patch(eq)
axT2.text(0.81, 0.80, "G: safe-linking poison", ha="center", va="top", fontsize=8.2,
          fontweight="bold", color="#7d3c98")
axT2.text(0.81, 0.66, "enc = target ^ (H+0xb00 >> 12)\n     = target ^ K", ha="center",
          va="center", fontsize=7.6, family="monospace", color="#222")
axT2.text(0.81, 0.47, "target = libc+0x2054c0\n(_IO_list_all), p64(enc)\nhas no whitespace bytes",
          ha="center", va="center", fontsize=7.2, family="monospace", color="#222")
axT2.text(0.81, 0.30, "-> data write sets\n_IO_list_all = F = %#x" % F, ha="center",
          va="center", fontsize=7.2, family="monospace", color="#7d3c98")

axB1 = fig.add_subplot(gs[2, 0])
axB1.set_xlim(0, 1); axB1.set_ylim(0, 1); axB1.axis("off")
axB1.set_title("tcache 0x50 list states", fontsize=9.8, color="#1f3b5c")
axB1.text(0.03, 0.90, "before G (after F):  head = H, count 3", fontsize=8.4, fontweight="bold")
for i, (lbl, addr, col) in enumerate([("H", "H", BLUE), ("struct2", "H+0xb00", BLUE), ("X", "H+0x450", ORANGE)]):
    x = 0.03 + i * 0.31
    box(axB1, x, 0.66, 0.20, 0.16, lbl, addr, col, tfs=8.2, bfs=7.2)
    if i < 2:
        arrow(axB1, x + 0.20, 0.74, x + 0.31, 0.74)
axB1.text(0.03, 0.53, "G notes overflow writes p64(enc) at H+0xb00", fontsize=8.2, fontweight="bold")
axB1.text(0.05, 0.43, "enc = target ^ (H+0xb00 >> 12) = target ^ K", fontsize=8.2,
          family="monospace", color="#7d3c98")
axB1.text(0.05, 0.34, "target = libc+%#x" % TARGET, fontsize=8.0, family="monospace", color="#555")
axB1.text(0.03, 0.22, "after G:  head = struct2 -> target, count 2", fontsize=8.4, fontweight="bold")
for i, (lbl, addr, col) in enumerate([("struct2", "H+0xb00", BLUE), ("target", "libc+0x2054c0", PURPLE)]):
    x = 0.06 + i * 0.44
    box(axB1, x, 0.02, 0.28, 0.14, lbl, addr, col, tfs=8.0, bfs=7.2)
arrow(axB1, 0.34, 0.09, 0.50, 0.09)

axB2 = fig.add_subplot(gs[2, 1])
axB2.set_xlim(0, 1); axB2.set_ylim(0, 1); axB2.axis("off")
axB2.set_title("Region B (0x1000 bytes) uploaded in slot1", fontsize=9.8, color="#1f3b5c")
rowsB = [
    ("0x000", "fake FILE F", "flags=S; [F]=S; _chain=0; lock=L; wide_data=W; mode=1; vtable=_IO_wfile_jumps", PURPLE),
    ("0x100", "wide_data W", "write_base=0, write_ptr=1, buf_base=0, wide_vtable=V", BLUE),
    ("0x200", "wide_vtable V", "V[0x68] = libc+0x5ef84 (pivot gadget)", ORANGE),
    ("0x280", "lock L / fldenv E", "zeroed lock; E control word 0x037f", GREY),
    ("0x300", "setcontext frame S", "rsp=R, rip=pop rdi;ret, fldenv=E, mxcsr=0x1f80", GREEN),
    ("0x500", "ROP chain R", "write PWNED; open/read/write 7 flag paths; exit(0)", GREEN),
    ("0xe00", "strings", "flag, flag.txt, /flag, /flag.txt, ./flag, /home/ctf/...", GREY),
    ("0xf00", "BUF", "read(3, BUF, 0x100) destination", GREY),
]
yy = 0.95
for off, name, desc, c in rowsB:
    fc, ec = c
    axB2.add_patch(Rectangle((0.02, yy - 0.095), 0.96, 0.105, fc=fc, ec=ec, lw=1.0))
    axB2.text(0.045, yy - 0.045, off, ha="left", va="center", fontsize=7.6,
              fontweight="bold", color=ec, family="monospace")
    axB2.text(0.15, yy - 0.045, name, ha="left", va="center", fontsize=7.6,
              fontweight="bold", color="#222")
    axB2.text(0.40, yy - 0.045, desc, ha="left", va="center", fontsize=6.7, color="#222")
    yy -= 0.118

fig.suptitle("sstvDecoder: stage 3 turns the notes overflow into an arbitrary 0x48-byte write at _IO_list_all",
             fontsize=12)
fig.subplots_adjust(left=0.02, right=0.98, top=0.92, bottom=0.03)
fig.savefig(os.path.join(OUT, "08-tcache-poison.png"), dpi=140)
plt.close(fig)
print("saved 08-tcache-poison.png")

# ---------------- 09 FSOP chain + setcontext ROP ----------------
fig, (axL, axR) = plt.subplots(1, 2, figsize=(14.2, 7.6),
                               gridspec_kw={"width_ratios": [1.22, 1.0]})
axL.set_xlim(0, 1); axL.set_ylim(0, 1); axL.axis("off")
axL.set_title("exit(0) -> FSOP -> setcontext -> ROP", fontsize=10.2, fontweight="bold",
              color="#1f3b5c")
chain = [
    ("menu 4  ->  exit(0)", "__run_exit_handlers -> _IO_cleanup -> _IO_flush_all_lockp", GREY, 0.880),
    ("fp = _IO_list_all = F  (heap)", "mode = 1 > 0, wide_data->write_ptr (1) > write_base (0)\n"
     "vtable = _IO_wfile_jumps (passes __libc_IO_vtables check)", PURPLE, 0.710),
    ("_IO_wfile_overflow(F, EOF)", "flags & 8 = 0, flags & 0x800 = 0, wide write_base = 0\n"
     "-> _IO_wdoallocbuf(F)", BLUE, 0.540),
    ("_IO_wdoallocbuf(F)", "wide buf_base = 0, flags & 2 = 0\n"
     "-> call [[wide_data+0xe0] + 0x68] = V[0x68] = libc+0x5ef84", ORANGE, 0.370),
    ("pivot gadget  libc+0x5ef84", "rbx = F; mov rsp, rbx; rdi = [F] = S; call setcontext(S)", RED, 0.200),
    ("setcontext(S) -> ROP at R", "rsp = [S+0xa0] = R, rip = [S+0xa8] = pop rdi;ret\n"
     "(no shadow stack: fs:[0x48] & 2 == 0 -> path 0x4aa86)", GREEN, 0.030),
]
for t, b, c, y in chain:
    box(axL, 0.02, y, 0.96, 0.140, t, b, c, tfs=8.6, bfs=7.3)
for i in range(len(chain) - 1):
    arrow(axL, 0.50, chain[i][3] - 0.002, 0.50, chain[i + 1][3] + 0.142)

axR.set_xlim(0, 1); axR.set_ylim(0, 1); axR.axis("off")
axR.set_title("fake FILE F @ %#x  and  setcontext frame S = B+0x300" % F,
              fontsize=9.2, color="#1f3b5c")
rows = [
    ("F+0x00", "flags = low32(S) = 0x...120 (bits 8/0x800/2 clear); [F] = S for pivot"),
    ("F+0x68", "_chain = NULL (end of list)"),
    ("F+0x88", "lock = B+0x280 (zeroed, writable)"),
    ("F+0xa0", "wide_data = B+0x100"),
    ("F+0xc0", "_mode = 1  (> 0 -> wide branch)"),
    ("F+0xd8", "vtable = libc+0x203228 (_IO_wfile_jumps)"),
    ("W+0x18", "wide _IO_write_base = 0"),
    ("W+0x20", "wide _IO_write_ptr = 1  (> base)"),
    ("W+0x30", "wide _IO_buf_base = 0  -> _IO_wdoallocbuf"),
    ("W+0xe0", "wide_vtable = V = B+0x200"),
    ("V+0x68", "wide __doallocate = libc+0x5ef84"),
    ("S+0xa0", "rsp = R = B+0x500"),
    ("S+0xa8", "rip = libc+0x10c08d (pop rdi; ret)"),
    ("S+0xe0", "fldenv ptr = E = B+0x290 (cw 0x037f)"),
    ("S+0x1c0", "mxcsr = 0x1f80"),
]
yy = 0.95
for off, txt in rows:
    axR.add_patch(Rectangle((0.02, yy - 0.045), 0.96, 0.052, fc="#fbfcfc",
                            ec="#d5d8dc", lw=0.8))
    axR.text(0.05, yy - 0.019, off, ha="left", va="center", fontsize=7.3,
             fontweight="bold", color="#1f3b5c", family="monospace")
    axR.text(0.19, yy - 0.019, txt, ha="left", va="center", fontsize=6.8,
             color="#222", family="monospace")
    yy -= 0.061

fig.suptitle("sstvDecoder: House-of-Apple-2 style FSOP ending in a clean open/read/write ROP chain",
             fontsize=12)
fig.text(0.02, 0.025,
         "ROP chain: write(1, \"PWNED!\\n\", 7); for p in [flag, flag.txt, /flag, /flag.txt, ./flag, "
         "/home/ctf/flag, /home/ctf/flag.txt]:\n"
         "            open(p, 0); read(3, BUF, 0x100); write(1, BUF, 0x100); exit(0)",
         ha="left", va="bottom", fontsize=7.0, color="#1e8449", family="monospace")
fig.subplots_adjust(left=0.02, right=0.98, top=0.90, bottom=0.10, wspace=0.10)
fig.savefig(os.path.join(OUT, "09-fsop-rop.png"), dpi=140)
plt.close(fig)
print("saved 09-fsop-rop.png")
