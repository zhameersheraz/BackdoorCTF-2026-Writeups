#!/usr/bin/env python3
"""Generate the real analysis figures for the couch potato writeup."""
import os
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

import solve as S

OUT = "C:/Users/ASUS/Downloads/BackdoorCTF_2026/writeups/couch-potato/assets"
os.makedirs(OUT, exist_ok=True)
plt.rcParams.update({"font.size": 10, "axes.titlesize": 11, "axes.grid": True, "grid.alpha": 0.3})

raw = S.load_sr()
frames = S.decode_ir(raw)

# ---------------- 07 RC-5: one frame waveform + press timeline ----------------
fig = plt.figure(figsize=(13.2, 6.6), constrained_layout=True)
gs = fig.add_gridspec(2, 1, height_ratios=[1.0, 1.15])
ax1 = fig.add_subplot(gs[0])
t0, bits, ok = frames[0]
t0s = int(round(t0 * S.SR))
n = int(14 * 2 * 88.89) + 60
seg = np.frombuffer(raw, dtype=np.uint8)[t0s:t0s + n] & 1
tt_ms = np.arange(len(seg)) * 10.0 / 1000.0
ax1.step(tt_ms, seg, where="post", color="#1f4e79", lw=1.4)
ax1.set_ylim(-0.25, 1.55)
ax1.set_xlim(0, tt_ms[-1])
HALF_MS = 0.8889
for k in range(29):
    ax1.axvline(k * HALF_MS, color="#999", ls=":", lw=0.6)
for k, ch in enumerate(bits):
    ax1.text((2 * k + 1) * HALF_MS, 1.30, ch, ha="center", va="center", fontsize=10,
             fontweight="bold", color="#c0392b" if ch == "1" else "#1f4e79")
    ax1.text((2 * k + 1) * HALF_MS, -0.12, f"b{13-k}", ha="center", va="center", fontsize=6.5, color="#666")
T, A, C = S.rc5_fields(bits)
name = S.SYS0.get(C, S.SYS2.get(C, str(C))) if A in (0, 2) else "?"
ax1.set_title(f"RC-5 frame at t = {t0:.3f} s: {bits}   ->   sys {A}, cmd {C} ({name}), toggle {T}")
ax1.set_xlabel("time from frame start (ms)   [half-bit grid = 0.889 ms]")
ax1.set_ylabel("IR (active low)")
ax1.set_yticks([0, 1])
ax1.set_yticklabels(["0 (low)", "1 (high)"])

# press timeline: collapse key repeats (same key, same toggle, gap < 0.2 s)
presses = []
prev_raw = None
for t, b, ok2 in frames:
    if not ok2:
        continue
    T2, A2, C2 = S.rc5_fields(b)
    if A2 not in (0, 2):
        continue
    nm = (S.SYS0 if A2 == 0 else S.SYS2).get(C2, str(C2))
    if prev_raw and prev_raw[1:] == (A2, C2, T2) and abs(t - prev_raw[0]) < 0.3:
        prev_raw = (t, A2, C2, T2)
        continue
    prev_raw = (t, A2, C2, T2)
    presses.append((t, A2, C2, T2, nm))

ax2 = fig.add_subplot(gs[1])
for i, (t, A2, C2, T2, nm) in enumerate(presses):
    col = "#c0392b" if A2 == 2 else "#1f4e79"
    h = 1.0 if i % 2 == 0 else 0.62
    ax2.plot([t, t], [0, h], color=col, lw=2.0, solid_capstyle="round")
    ax2.plot([t], [h], "o", color=col, ms=5)
    ax2.text(t, h + 0.06, nm, rotation=45, ha="left", va="bottom", fontsize=8.5, color=col)
ax2.set_xlim(0, 108)
ax2.set_ylim(0, 1.95)
ax2.set_yticks([])
ax2.set_xlabel("capture time (s)   [blue = TV keys (system 0), red = teletext keys (system 2)]")
ax2.set_title(f"{len(frames)} IR frames -> {len(presses)} key presses after collapsing repeats")
for x in (31.501, 37.501, 45.501, 46.501, 73.001, 79.001, 87.001, 88.001):
    ax2.axvline(x, color="#c0392b", ls="--", lw=0.7, alpha=0.45)
fig.suptitle("couch potato: decoding the RC-5 remote from the IR probe", fontsize=12)
fig.savefig(f"{OUT}/07-rc5.png", dpi=140)
plt.close(fig)
print("saved 07-rc5.png, presses:", len(presses))

# ---------------- 08 CEC: OSD hint frames, ACK vs noACK ----------------
cec = S.decode_cec(raw)
osd = [(t, bytes(d[2:]), ack) for t, ini, des, d, ack in cec if d and d[0] == 0x64]
fig, ax = plt.subplots(figsize=(13.2, 5.4), constrained_layout=True)
for i, (t, d, ack) in enumerate(osd):
    txt = d.decode()
    col = "#1e8449" if ack else "#95a5a6"
    ax.plot([t, t], [0, 1], color=col, lw=2.6, solid_capstyle="round", alpha=1.0 if ack else 0.8)
    ax.plot([t], [1], "o", color=col, ms=6)
    ax.text(t, 1.06 + (0.30 if i % 2 else 0.0), txt, rotation=32, ha="left", va="bottom",
            fontsize=8.6, color=col, fontweight="bold" if ack else "normal")
ax.set_xlim(19.4, 27.4)
ax.set_ylim(0, 1.85)
ax.set_yticks([])
ax.set_xlabel("capture time (s)")
ax.set_title("CEC Set OSD String (opcode 0x64) frames: only TV-ACKed ones count")
ax.annotate("time sync: 21:05:00 at t=20.000 s\n=> capture t=0 is 21:04:40",
            (20.0, 0.72), xytext=(21.0, 0.24), fontsize=8.8, color="#1e8449",
            arrowprops=dict(arrowstyle="->", color="#1e8449", lw=1.1),
            bbox=dict(fc="white", ec="none", alpha=0.75, pad=1.5))
ax.annotate("PGCRC8 07 = crc8('552')\n=> page 552 (retries 12 = crc8('555'))",
            (23.694, 0.60), xytext=(22.05, 0.08), fontsize=8.8, color="#1e8449",
            arrowprops=dict(arrowstyle="->", color="#1e8449", lw=1.1),
            bbox=dict(fc="white", ec="none", alpha=0.75, pad=1.5))
ax.annotate("HIDDEN ROW\n=> row 27", (26.06, 0.62), xytext=(24.55, 0.42), fontsize=8.8,
            color="#1e8449", arrowprops=dict(arrowstyle="->", color="#1e8449", lw=1.1),
            bbox=dict(fc="white", ec="none", alpha=0.75, pad=1.5))
ax.text(0.012, 0.96, "green = ACKed by TV   grey = un-ACKed retry/decoy", transform=ax.transAxes,
        fontsize=8.8, color="#333", va="top")
fig.suptitle("couch potato: the CEC line reveals the page number and the clock offset", fontsize=12)
fig.savefig(f"{OUT}/08-cec.png", dpi=140)
plt.close(fig)
print("saved 08-cec.png, osd frames:", len(osd))

# ---------------- 09 carousel: 7E1 subpages on air + HOLD/REVEAL ----------------
tt = S.TT()
e71 = []
for pg in tt.pages:
    if pg["mag"] == 7 and pg["nib"][:2] == (1, 14):
        e71.append((tt.hdr_secs(pg), tt.sub(pg)))
e71.sort()
cap = [(w - 40, s) for w, s in e71]  # capture t=0 is 21:04:40
spans = {}
for k, (w, s) in enumerate(cap):
    j = k + 1
    while j < len(cap) and cap[j][1] == s:
        j += 1
    end = cap[j][0] if j < len(cap) else w + 3
    spans.setdefault(s, []).append((w, end))

subs = sorted(spans, key=lambda s: min(w for w, _ in spans[s]))
subs = [s for s in subs if any(a < 120 and b > 0 for a, b in spans[s])]
fig, ax = plt.subplots(figsize=(13.2, 5.8), constrained_layout=True)
for y, s in enumerate(subs):
    desc = S.MOSAIC.get(s) or S.TEXT.get(s) or "(no answer)"
    if s in (1, 6):
        col = "#c0392b" if s == 1 else "#1e8449"
    elif s in S.TEXT:
        col = "#b9770e"
    else:
        col = "#3b6ea5"
    for (a, b) in spans[s]:
        a2, b2 = max(a, 0), min(b, 120)
        if b2 <= a2:
            continue
        ax.barh(y, b2 - a2, left=a2, height=0.62, color=col, alpha=0.9 if s in (1, 6) else 0.65,
                edgecolor="black" if s in (1, 6) else "none", lw=0.8)
    label = f"sub {s:02d}  {desc[:28]}"
    ax.text(123, y, label, va="center", ha="left", fontsize=7.8, color="#222")
ax.set_yticks(range(len(subs)))
ax.set_yticklabels([f"{s:02d}" for s in subs], fontsize=8)
ax.set_ylabel("7E1 subpage")
ax.set_xlim(0, 168)
ax.set_ylim(-0.8, len(subs) + 1.1)
ax.set_xlabel("capture time (s)   (capture ends at 120 s)")
events = [(31.501, "HOLD", "#c0392b"), (37.501, "REVEAL", "#c0392b"), (46.501, "HOLD", "#c0392b"),
          (73.001, "HOLD", "#1e8449"), (79.001, "REVEAL", "#1e8449"), (88.001, "HOLD", "#1e8449")]
for x, nm, col in events:
    ax.axvline(x, color=col, ls="--", lw=1.1)
    ax.text(x, len(subs) - 0.15, f"{nm}\n{x:.1f}s", ha="center", va="bottom", fontsize=7.6, color=col)
ax.axvspan(31.501, 46.501, color="#c0392b", alpha=0.07)
ax.axvspan(73.001, 88.001, color="#1e8449", alpha=0.07)
y1 = subs.index(1); y6 = subs.index(6)
ax.text(41.0, y1 - 0.82, "frozen on sub 01\n-> flag{vanilla_sponge_cake_topped", ha="center", va="center",
        fontsize=8.2, color="#8e2418",
        bbox=dict(fc="white", ec="none", alpha=0.78, pad=1.5))
ax.text(82.5, y6 - 0.82, "frozen on sub 06\n-> _with_whipped_cream_and_berries}", ha="center", va="center",
        fontsize=8.2, color="#145a32",
        bbox=dict(fc="white", ec="none", alpha=0.78, pad=1.5))
fig.suptitle("couch potato: 7E1 subpages on air during the capture, and what HOLD/REVEAL froze", fontsize=12)
fig.savefig(f"{OUT}/09-carousel.png", dpi=140)
plt.close(fig)
print("saved 09-carousel.png, subpages:", len(subs))
