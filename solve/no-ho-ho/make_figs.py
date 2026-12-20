#!/usr/bin/env python3
"""Generate the real analysis figures for the NO HO HO writeup."""
import os
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, Rectangle

import csi
from seg8 import load_sess
from analyze import measure, cmean, SESS

OUT = "C:/Users/ASUS/Downloads/BackdoorCTF_2026/writeups/no-ho-ho/assets"
os.makedirs(OUT, exist_ok=True)
plt.rcParams.update({"font.size": 10, "axes.titlesize": 11, "axes.grid": True, "grid.alpha": 0.3})

COLS = np.array([180, 360, 540]) * 25.4 / 420 + 2.5
ROWS = np.array([400, 580, 760, 940]) * 25.4 / 420 - 4.5
KEYS = [["1", "2", "3"], ["4", "5", "6"], ["7", "8", "9"], ["*", "0", "#"]]
ANTS = np.array([(5, -10), (39, -10), (5, 40)], float)
LAM0 = 299.792458 / 5.24
LAM_EFF = LAM0 / np.sqrt(3.42)
SKEW = np.array([12.0, 21.4, 31.7])


def wrapd(a, b):
    return (a - b + 180) % 360 - 180


def predict_all():
    out = []
    for r, y in enumerate(ROWS):
        for c, x in enumerate(COLS):
            d = np.hypot(x - ANTS[:, 0], y - ANTS[:, 1])
            phi = -360.0 * (d / LAM0 + SKEW / LAM_EFF)
            p1 = (phi[1] - phi[0] + 180) % 360 - 180
            p2 = (phi[2] - phi[0]) % 360
            out.append((KEYS[r][c], p1, p2, d))
    return out


# ---------------- 08 setup: board layout + predicted phases ----------------
fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12.5, 5.4), constrained_layout=True)
ax1.set_title("Calibration geometry (mm): keys + 3 RX LNAs")
for r, y in enumerate(ROWS):
    for c, x in enumerate(COLS):
        ax1.add_patch(Rectangle((x - 3.4, y - 3.4), 6.8, 6.8, fc="#e8f1fb", ec="#3b6ea5", lw=1.2, zorder=2))
        ax1.text(x, y, KEYS[r][c], ha="center", va="center", fontsize=12, fontweight="bold", color="#1f3b5c", zorder=3)
offs = {0: (-10, 2, "right"), 1: (0, 10, "center"), 2: (-10, -4, "right")}
for i, (ax_, ay_) in enumerate(ANTS):
    ax1.plot(ax_, ay_, marker="^", ms=12, color="#c0392b", mec="black", zorder=4)
    dx, dy, ha = offs[i]
    va = "bottom" if i == 1 else "center"
    ax1.annotate(f"LNA{i}\n({ax_:.0f},{ay_:.0f})", (ax_, ay_), textcoords="offset points", xytext=(dx, dy), ha=ha, va=va, fontsize=9, color="#8e2418")
ax1.plot(22, -15, marker="s", ms=8, color="#7f8c8d", zorder=4)
ax1.annotate("pa (22,-15)\n(common, cancels)", (22, -15), textcoords="offset points", xytext=(10, -4), ha="left", va="top", fontsize=8, color="#555")
for i in range(3):
    ax1.plot([COLS[1], ANTS[i, 0]], [ROWS[1], ANTS[i, 1]], ls="--", lw=1.0, color="#c0392b", alpha=0.55, zorder=1)
ax1.set_xlim(-14, 49)
ax1.set_ylim(62, -30)
ax1.set_aspect("equal")
ax1.set_xlabel("x (mm)")
ax1.set_ylabel("y (mm)")
ax1.grid(alpha=0.25)

preds = predict_all()
ax2.set_title("Predicted relative phases for all 12 keys")
for k, p1, p2, d in preds:
    col = "#1f4e79" if k.isdigit() else "#888888"
    ax2.scatter([p1], [p2], s=55, color=col, zorder=3)
    ax2.annotate(k, (p1, p2), textcoords="offset points", xytext=(5, 4), fontsize=10, fontweight="bold", color=col)
ax2.set_xlim(-180, -15)
ax2.set_ylim(0, 360)
ax2.set_xlabel("ph1 (deg)")
ax2.set_ylabel("ph2 (deg, mod 360)")
fig.suptitle("NO HO HO: keys and antennas from the static files, and the phases they predict", fontsize=12)
fig.savefig(f"{OUT}/08-setup.png", dpi=140)
plt.close(fig)
print("saved 08-setup.png")

# ---------------- 09 trajectory: averaging + dwells + coherence ----------------
M = 300
S = load_sess("callsA")
acc, acc2 = csi.avg_traj(S, M)
p1 = np.degrees(np.angle(acc))
p2 = np.degrees(np.angle(acc2))
# per-call binned phasors (for the noise illustration)
M1 = 60
per1 = []
for ch in S:
    n = len(ch)
    z = ch[:, 1] * np.conj(ch[:, 0])
    u = z / np.abs(z)
    idx = (np.arange(n) * M1 / n).astype(int)
    b = np.zeros(M1, complex)
    for k in range(M1):
        sel = idx == k
        if sel.any():
            b[k] = u[sel].mean()
    per1.append(np.degrees(np.angle(b / np.abs(b))))
per1 = np.array(per1)
avg60 = np.degrees(np.angle(np.mean(np.exp(1j * np.radians(per1)), axis=0)))
x60 = np.linspace(0, 300, M1)

fig, axes = plt.subplots(3, 1, figsize=(12.5, 8.6), sharex=True, constrained_layout=True)
ax = axes[0]
for i in range(10):
    ax.plot(x60, per1[i], color="#b0b0b0", lw=0.7, alpha=0.6)
ax.plot(x60, avg60, color="#1f4e79", lw=2.2, label="average of 10 calls")
ax.set_ylabel("ph1 (deg)")
ax.set_ylim(-195, 195)
ax.set_title("ph1 per call (gray, 60 bins) and the 10-call average (blue)")
ax.legend(loc="upper right", fontsize=9)

ax = axes[1]
ax.plot(p1, color="#1f4e79", lw=2.0, label="ph1")
ax.plot(p2, color="#d35400", lw=2.0, label="ph2")
labels = ["home", "d1", "d2", "d3", "d4", "d5", "d6", "home"]
for j in range(8):
    c = 15 + 39 * j
    ax.axvline(c, color="#2c3e50", ls="--", lw=0.9, alpha=0.6)
    ax.text(c, 208, labels[j], ha="center", va="top", fontsize=8, color="#2c3e50")
    if 1 <= j <= 6:
        ax.axvspan(c - 6, c + 6, color="#f1c40f", alpha=0.25)
ax.set_ylim(-190, 212)
ax.set_ylabel("phase (deg)")
ax.set_title("Averaged trajectory: home + 6 digit dwells (yellow windows) + home")
ax.legend(loc="lower left", fontsize=9, ncol=2)

ax = axes[2]
ax.plot(np.abs(acc), color="#1f4e79", lw=1.8, label="|R| ph1")
ax.plot(np.abs(acc2), color="#d35400", lw=1.8, label="|R| ph2")
for j in range(8):
    c = 15 + 39 * j
    ax.axvline(c, color="#2c3e50", ls="--", lw=0.9, alpha=0.6)
ax.set_ylim(0, 1.05)
ax.set_xlim(0, 300)
ax.set_xlabel("normalized time (bins of 300)")
ax.set_ylabel("resultant length |R|")
ax.set_title("Coherence across the 10 calls: ~1.0 on dwells, drops in transitions")
ax.legend(loc="lower right", fontsize=9, ncol=2)
fig.suptitle("phy_ring0 (callsA): 10 calls of the same keypad trace average into 8 clean dwell plateaus", fontsize=12)
fig.savefig(f"{OUT}/09-trajectory.png", dpi=140)
plt.close(fig)
print("saved 09-trajectory.png")

# ---------------- 10 clusters ----------------
pts = []
for nm in SESS:
    o, d = measure(nm)
    for j in range(1, 7):
        c, q1, q2, r1, r2 = d[j]
        pts.append((q1, q2 % 360, nm))
cl = []
for p in pts:
    cl.append([p])
while True:
    best = None
    for i in range(len(cl)):
        for j in range(i + 1, len(cl)):
            m1 = cmean([(p[0], p[1] % 360) for p in cl[i]])
            m2 = cmean([(p[0], p[1] % 360) for p in cl[j]])
            dd = np.hypot(wrapd(m1[0], m2[0]), wrapd(m1[1], m2[1]))
            if best is None or dd < best[0]:
                best = (dd, i, j)
    if best is None or best[0] > 22:
        break
    _, i, j = best
    cl[i] += cl[j]
    del cl[j]
cl.sort(key=lambda c: -len(c))

fig, ax = plt.subplots(figsize=(10.5, 6.4), constrained_layout=True)
colors = plt.cm.tab10(np.linspace(0, 1, len(SESS)))
for nm, col in zip(SESS, colors):
    xs = [p[0] for p in pts if p[2] == nm]
    ys = [p[1] for p in pts if p[2] == nm]
    ax.scatter(xs, ys, s=38, color=col, alpha=0.85, label=nm, edgecolors="white", linewidths=0.4)
cl_off = {0: (-12, 2, "right"), 1: (-12, 2, "right"), 2: (-12, 2, "right"), 3: (0, 14, "center"),
          4: (0, 14, "center"), 5: (0, -20, "center"), 6: (-12, 2, "right"), 7: (12, 2, "left"),
          8: (0, -20, "center"), 9: (-12, 2, "right")}
for k, c in enumerate(cl):
    m = cmean([(p[0], p[1]) for p in c])
    my = m[1] % 360
    ax.scatter([m[0]], [my], marker="*", s=230, color="black", zorder=5)
    dx, dy, ha = cl_off[k]
    ax.annotate(f"K{k} (n={len(c)})", (m[0], my), textcoords="offset points", xytext=(dx, dy), ha=ha, fontsize=10, fontweight="bold")
ax.set_xlim(-180, -12)
ax.set_ylim(-6, 368)
ax.set_xlabel("ph1 (deg)")
ax.set_ylabel("ph2 (deg, mod 360)")
ax.set_title("42 digit-dwell observations from 7 sessions collapse into 10 clusters")
ax.legend(loc="upper left", bbox_to_anchor=(1.01, 1.0), fontsize=8, title="session")
fig.savefig(f"{OUT}/10-clusters.png", dpi=140)
plt.close(fig)
print("saved 10-clusters.png")

# ---------------- 11 mapping: clusters vs predicted keys ----------------
C = np.array([cmean([(p[0], p[1]) for p in c]) for c in cl])
C[:, 1] %= 360
P = np.array([(p1_, p2_) for _, p1_, p2_, _ in preds])
D = np.hypot(wrapd(C[:, 0:1], P[None, :, 0]), wrapd(C[:, 1:2], P[None, :, 1]))
from scipy.optimize import linear_sum_assignment
r, cidx = linear_sum_assignment(D)

fig, ax = plt.subplots(figsize=(10.5, 6.6), constrained_layout=True)
for j, (k, q1, q2, d) in enumerate(preds):
    col = "#1f4e79" if k.isdigit() else "#888888"
    ax.scatter([q1], [q2], marker="s", s=170, facecolors="none", edgecolors=col, linewidths=1.7, zorder=2)
    ax.annotate(k, (q1, q2), textcoords="offset points", xytext=(9, 6), fontsize=10.5, fontweight="bold", color=col, zorder=6)
moff = {0: (-10, -2, "right"), 1: (-10, 0, "right"), 2: (-10, 0, "right"), 3: (-10, 0, "right"),
        4: (-10, 0, "right"), 5: (-10, -2, "right"), 6: (-10, 0, "right"), 7: (10, 0, "left"),
        8: (-10, 0, "right"), 9: (-10, 0, "right")}
for i, j in zip(r, cidx):
    err = D[i, j]
    ax.scatter([C[i, 0]], [C[i, 1]], marker="o", s=48, color="#c0392b", zorder=5)
    dx, dy, ha = moff[i]
    ax.annotate(f"K{i}", (C[i, 0], C[i, 1]), textcoords="offset points", xytext=(dx, dy), ha=ha, fontsize=9, color="#c0392b", fontweight="bold", zorder=6)
    ax.add_patch(FancyArrowPatch((C[i, 0], C[i, 1]), (preds[j][1], preds[j][2]), arrowstyle="-|>",
                                 mutation_scale=10, lw=1.1, color="#27ae60", shrinkA=3, shrinkB=8, zorder=3))
ax.scatter([], [], marker="o", s=48, color="#c0392b", label="measured cluster (7 sessions)")
ax.scatter([], [], marker="s", s=170, facecolors="none", edgecolors="#1f4e79", linewidths=1.7, label="predicted key (0 free params)")
ax.plot([], [], color="#27ae60", lw=1.2, label="Hungarian assignment, error in deg")
ax.set_xlim(-182, -12)
ax.set_ylim(-8, 372)
ax.set_xlabel("ph1 (deg)")
ax.set_ylabel("ph2 (deg, mod 360)")
ax.set_title("Clusters vs predicted keys: rms 4.23 deg (max 7.8), every margin 27+ deg")
ax.legend(loc="lower right", fontsize=8.5)
fig.savefig(f"{OUT}/11-mapping.png", dpi=140)
plt.close(fig)
print("saved 11-mapping.png")
