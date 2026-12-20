#!/usr/bin/env python3
"""Generate the real analysis figures for the Fun n Games writeup."""
import os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch, Rectangle

from bonus_stats import HANDS, trails, bonus_positions

OUT = "C:/Users/ASUS/Downloads/BackdoorCTF_2026/writeups/fun-n-games/assets"
os.makedirs(OUT, exist_ok=True)
plt.rcParams.update({"font.size": 10, "axes.titlesize": 11})

# unique 9-bonus trail (recomputed from the real hands)
per_hand = []
for (L, R, tiles) in HANDS:
    good = [(tr, bonus_positions(L, R, tr)) for tr in trails(L, R, tiles)]
    per_hand.append(good)
combo = None
for (t1, b1) in per_hand[0]:
    if len(b1) != 3:
        continue
    for (t2, b2) in per_hand[1]:
        if len(b2) != 3:
            continue
        for (t3, b3) in per_hand[2]:
            if len(b3) == 3:
                combo = [(t1, b1), (t2, b2), (t3, b3)]

# ---------------- 01 hands + tile placement ----------------
fig, axes = plt.subplots(3, 1, figsize=(12.5, 6.2), constrained_layout=True)
for hi, (ax, (L, R, tiles)) in enumerate(zip(axes, HANDS)):
    tr, bp = combo[hi]
    ax.set_title("Hand %d: start ends L=%d, R=%d" % (hi + 1, L, R), loc="left", fontsize=11)
    ax.set_xlim(-0.6, 8.8)
    ax.set_ylim(-0.9, 1.5)
    ax.axis("off")
    # start ends
    ax.add_patch(Rectangle((-0.35, 0.25), 0.55, 0.55, fc="#fde2c8", ec="#a15c1e", lw=1.4))
    ax.text(-0.075, 0.525, str(L), ha="center", va="center", fontsize=14, fontweight="bold", color="#7a3f0d")
    ax.text(-0.075, 0.95, "L", ha="center", va="center", fontsize=10, color="#7a3f0d")
    ax.add_patch(Rectangle((8.05, 0.25), 0.55, 0.55, fc="#d6ebf7", ec="#1e5f8a", lw=1.4))
    ax.text(8.325, 0.525, str(R), ha="center", va="center", fontsize=14, fontweight="bold", color="#12466b")
    ax.text(8.325, 0.95, "R", ha="center", va="center", fontsize=10, color="#12466b")
    # sequence of placed tiles left to right as the chain grows
    for i, (end, d1, d2) in enumerate(tr):
        x = 0.55 + i * 1.2
        call = [b for (idx, sc, b) in bp if idx == i]
        fc = "#fff3b0" if call else "#eef1f4"
        ec = "#b58b00" if call else "#7c8794"
        ax.add_patch(Rectangle((x, 0.3), 0.95, 0.45, fc=fc, ec=ec, lw=1.5, zorder=2))
        ax.plot([x + 0.475, x + 0.475], [0.3, 0.75], color=ec, lw=1.2, zorder=3)
        ax.text(x + 0.24, 0.525, str(d1), ha="center", va="center", fontsize=13, fontweight="bold", zorder=4)
        ax.text(x + 0.72, 0.525, str(d2), ha="center", va="center", fontsize=13, fontweight="bold", zorder=4)
        ax.text(x + 0.475, 0.12, "m%d %s" % (i + 1, "L" if end == "l" else "R"),
                ha="center", va="center", fontsize=8.5, color="#444")
        if call:
            ax.text(x + 0.475, 0.9, "call %d" % call[0], ha="center", va="center",
                    fontsize=9, color="#8a6a00", fontweight="bold")
        if i < len(tr) - 1:
            ax.annotate("", xy=(x + 1.18, 0.525), xytext=(x + 0.97, 0.525),
                        arrowprops=dict(arrowstyle="->", color="#9aa3ad", lw=1.2))
fig.suptitle("Fun n Games: the three dealt hands and the unique 9-bonus domino trail", fontsize=12.5)
fig.savefig(f"{OUT}/01-hands.png", dpi=150)
plt.close(fig)

# ---------------- 02 bonus distribution ----------------
counts = {}
for (t1, b1) in per_hand[0]:
    for (t2, b2) in per_hand[1]:
        for (t3, b3) in per_hand[2]:
            k = len(b1) + len(b2) + len(b3)
            counts[k] = counts.get(k, 0) + 1
ks = sorted(counts)
vals = [counts[k] for k in ks]
fig, ax = plt.subplots(figsize=(9.5, 4.6), constrained_layout=True)
bars = ax.bar(ks, vals, color="#5b8fd6", edgecolor="#2c5c9a")
bars[ks.index(9)].set_color("#d64545")
bars[ks.index(9)].set_edgecolor("#8f1f1f")
for k, v in zip(ks, vals):
    ax.text(k, v * 1.25, str(v), ha="center", va="bottom", fontsize=8.5,
            color="#8f1f1f" if k == 9 else "#333")
ax.set_yscale("log")
ax.set_xticks(ks)
ax.set_xlabel("bonuses banked over the 18 moves (outer D+0x11c)")
ax.set_ylabel("trail combinations (log scale)")
ax.set_title("All 84,000 valid domino trails: exactly one combination reaches 9 bonuses")
ax.grid(axis="y", alpha=0.3)
ax.set_ylim(0.8, max(vals) * 4)
fig.savefig(f"{OUT}/02-bonus-dist.png", dpi=150)
plt.close(fig)

# ---------------- 03 score path ----------------
fig, axes = plt.subplots(1, 3, figsize=(12.8, 4.3), constrained_layout=True, sharey=False)
for hi, (ax, (L, R, tiles)) in enumerate(zip(axes, HANDS)):
    tr, bp = combo[hi]
    scores = [L + R]
    for (end, d1, d2) in tr:
        scores.append(scores[-1] + d1 + d2)
    ax.step(range(0, 7), scores, where="post", color="#3b6ea5", lw=2)
    ax.scatter(range(0, 7), scores, color="#3b6ea5", zorder=3, s=28)
    for (idx, sc, b) in bp:
        ax.scatter([idx + 1], [sc], color="#d64545", s=110, marker="*", zorder=4)
        ax.annotate("call %d" % b, (idx + 1, sc), textcoords="offset points", xytext=(4, 8),
                    fontsize=9, color="#a02020", fontweight="bold")
    ax.axhline(0, color="#999", lw=0.6)
    ax.set_title("Hand %d: %d bonuses" % (hi + 1, len(bp)))
    ax.set_xlabel("move")
    if hi == 0:
        ax.set_ylabel("score after CALL_1C (D+0xf4)")
    ax.set_xticks(range(0, 7))
    ax.grid(alpha=0.3)
fig.suptitle("Score progression of the 9-bonus trail (red stars are score % 5 == 0 calls)", fontsize=12)
fig.savefig(f"{OUT}/03-score-path.png", dpi=150)
plt.close(fig)

# ---------------- 04 architecture ----------------
fig, ax = plt.subplots(figsize=(12.8, 5.6), constrained_layout=True)
ax.set_xlim(0, 12.8)
ax.set_ylim(0, 5.6)
ax.axis("off")


def box(x, y, w, h, title, lines, fc, ec):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.03,rounding_size=0.12",
                                fc=fc, ec=ec, lw=1.6))
    ax.text(x + w / 2, y + h - 0.22, title, ha="center", va="center", fontsize=10.5,
            fontweight="bold", color=ec)
    for i, l in enumerate(lines):
        ax.text(x + 0.12, y + h - 0.55 - i * 0.24, l, ha="left", va="center", fontsize=8.4, color="#222")


box(0.2, 3.3, 3.6, 1.9, "outer ELF (static AArch64)",
    ["HKDF + AES-256-CBC -> inner.elf in memfd",
     "fork + ptrace driver (0x402950)",
     "game state D (0x138 bytes):",
     "  hands, score, token D+0xf6, bonus count"], "#eaf2fb", "#2c5c9a")
box(4.5, 3.3, 3.9, 1.9, "inner ELF (game + VM)",
    ["Mastermind 5245 -> 3 domino hands",
     "per move: VM (0x4059b0) decodes 0x4a bytes",
     "  with a per-move opcode map from S+0x88",
     "CALL_1C place tile / CALL_1D call bonus"], "#eef7ec", "#2e7d32")
box(9.0, 3.3, 3.5, 1.9, "mock channel (inner)",
    ["C++ channel object, id 0x40c",
     "writes: 32B token, 32B key, request msg",
     "reply: 0x2c bytes (32B + 12B IV part)",
     "reply[0:32] becomes next S+0x1fa"], "#fdf1e3", "#a15c1e")

ax.annotate("", xy=(4.45, 4.6), xytext=(3.85, 4.6),
            arrowprops=dict(arrowstyle="<->", color="#444", lw=1.6))
ax.text(4.15, 4.95, "brk traps", ha="center", fontsize=8.5, color="#444")
ax.text(4.15, 4.2, "0x4027d0", ha="center", fontsize=8.0, color="#666")
ax.annotate("", xy=(8.95, 4.3), xytext=(8.45, 4.3),
            arrowprops=dict(arrowstyle="<->", color="#444", lw=1.6))
ax.text(8.7, 4.65, "msg 0x21", ha="center", fontsize=8.5, color="#444")

box(0.2, 0.4, 5.4, 2.3, "outer dispatch per move",
    ["op 1 Mastermind, op 2 deal hand (score = L+R)",
     "op 3 finalize: msg 4 HMAC -> new token D+0xf6",
     "     D+0x128++ (18 moves), clears D+0x134/135",
     "op 4 CALL_1C: tile in hand, unused -> score += d1+d2",
     "op 4 CALL_1D: score>4 and score%5==0 and call==score//5",
     "     -> D+0x11c++ (bonus count), D+0x118 += score//5",
     "op 5 final: tag 0x0a iff D+0x11c == 9 (else 0x08)"], "#f4f4f8", "#555")
box(6.2, 0.4, 6.3, 2.3, "final stage (inner 0x405ea0)",
    ["requires S+0x2ec == 18 (18 valid moves)",
     "trap op 5 -> outer token, tag 0x0a with 9 bonuses",
     "msg 0x34 || token -> channel reply (0x2c bytes)",
     "AES-256-CBC decrypt 0x32 zero bytes",
     "  key = reply[0:32], iv = 0 || reply[32:44]",
     "XOR rodata 0x698318, SHA-256[:8] == 0e2209cebc11b857",
     "prints the 0x32-byte flag"], "#fdeeee", "#8f1f1f")
fig.suptitle("Fun n Games: outer ptrace driver, inner VM game and mock channel", fontsize=12.5)
fig.savefig(f"{OUT}/04-arch.png", dpi=150)
plt.close(fig)
print("figures written to", OUT)
