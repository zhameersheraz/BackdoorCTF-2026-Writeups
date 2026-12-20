#!/usr/bin/env python3
"""Generate the real analysis figures for the Chainvote writeup."""
import os, pickle
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

OUT = "C:/Users/ASUS/Downloads/BackdoorCTF_2026/writeups/chainvote/assets"
os.makedirs(OUT, exist_ok=True)
plt.rcParams.update({"font.size": 10, "axes.titlesize": 11, "axes.grid": True, "grid.alpha": 0.3})

# ---------------- 05 candidates: 58,653 d candidates, found at #6894 ----------------
cands = pickle.load(open("cand_d_all.pkl", "rb"))
bits = np.array([b for b, _ in cands])
idx = np.arange(len(cands))
hit = 6894
print("candidates:", len(cands), "bits range:", bits.min(), bits.max(), "hit bits:", bits[hit])

fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12.5, 4.8), constrained_layout=True)
ax1.hist(bits, bins=40, color="#3b6ea5", edgecolor="white")
ax1.set_yscale("log")
ax1.axvline(bits[hit], color="#c0392b", ls="--", lw=1.6)
ax1.text(0.03, 0.96, f"matched candidate\n#{hit} ({bits[hit]} bits)", transform=ax1.transAxes,
         va="top", ha="left", fontsize=9, color="#8e2418",
         bbox=dict(fc="white", ec="#c0392b", alpha=0.85, lw=0.7))
ax1.set_xlabel("bit length of the larger RSA prime (max of p, q)")
ax1.set_ylabel("candidate d values (log scale)")
ax1.set_title("58,653 candidate d values from 343 nextprime(g) pairs")

ax2.scatter(idx, bits, s=2, color="#3b6ea5", alpha=0.35, rasterized=True)
ax2.scatter([hit], [bits[hit]], s=70, color="#c0392b", zorder=5, edgecolor="black", lw=0.6)
ax2.annotate(f"#6894 -> r = H(d, alice.x, 0) matches R_alice\n(1.79 s of windowed EC mults)",
             (hit, bits[hit]), xytext=(hit + 9000, 520), textcoords="data", fontsize=9, color="#8e2418",
             arrowprops=dict(arrowstyle="->", color="#8e2418", lw=1.1))
ax2.set_xlabel("candidate index in the enumeration")
ax2.set_ylabel("max prime bit length")
ax2.set_title("Scanning candidates against alice's genesis block")
fig.suptitle("Chainvote: enumerating the registrar's RSA exponent d", fontsize=12)
fig.savefig(f"{OUT}/05-candidates.png", dpi=140)
plt.close(fig)
print("saved 05-candidates.png")

# ---------------- 06 HNP: residual nonces from the 80 checkpoints ----------------
d = pickle.load(open("dryrun_x.pkl", "rb"))
sigs = d["sigs"]; x = d["x"]
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
B = 1 << 250
ks = np.array([((s - e * x) % N) / B for e, s in sigs], dtype=float)
print("residuals/B: n=%d min=%.4f max=%.4f mean=%.4f" % (len(ks), ks.min(), ks.max(), ks.mean()))

fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12.5, 4.6), constrained_layout=True)
ax1.plot(np.arange(len(ks)), ks, "o-", ms=3.5, lw=0.8, color="#1f4e79")
ax1.axhline(1.0, color="#c0392b", ls="--", lw=1.4)
ax1.text(len(ks) * 0.52, 1.02, "bound k < 2^250", color="#8e2418", fontsize=9)
ax1.set_ylim(0, 1.12)
ax1.set_xlabel("checkpoint index i")
ax1.set_ylabel("k_i / 2^250   (k_i = s_i - e_i*x mod N)")
ax1.set_title("Recovered nonces all sit under the 2^250 bound")

ax2.hist(ks, bins=20, range=(0, 1), color="#3b6ea5", edgecolor="white")
ax2.axvline(0.5, color="#7f8c8d", ls=":", lw=1.2)
ax2.text(0.5, ax2.get_ylim()[1] * 0.93, "centering point\n2^249", ha="center", va="top", fontsize=8.5, color="#555")
ax2.set_xlim(0, 1)
ax2.set_xlabel("k_i / 2^250")
ax2.set_ylabel("checkpoints")
ax2.set_title("80 nonces, uniform on [0, 2^250)")
fig.suptitle("Chainvote: HNP lattice solution verified on the 80 guardian checkpoints", fontsize=12)
fig.savefig(f"{OUT}/06-hnp.png", dpi=140)
plt.close(fig)
print("saved 06-hnp.png")
