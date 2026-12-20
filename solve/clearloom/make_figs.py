#!/usr/bin/env python3
"""Generate analysis figures for the Clearloom write-up from the real bundle and recovered secret."""
import json, math, os, collections
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch, Rectangle
import numpy as np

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
NAVY = "#1f3b5c"

bundle = json.load(open(os.path.join(HERE, "bundle_raw.json")))
svec = json.load(open(os.path.join(HERE, "solution.json")))["s"]
n, m, q, eb = bundle["n"], bundle["m"], bundle["q"], bundle["e_bound"]
A, bv = bundle["A"], bundle["b"]

# real residuals: e_i = (b_i - <A_i, s>) mod q, centered
res = []
for i in range(m):
    r = (bv[i] - sum(A[i][j] * svec[j] for j in range(n))) % q
    if r > q // 2:
        r -= q
    res.append(r)
maxe = max(abs(x) for x in res)

# real solver numbers (solver_out.txt, TIO run)
T_LLL0, T_LLL099 = 0.562485, 3.36521
T_TOUR1, T_FOUND, T_WALL = 3.95288, 4.32084, 6.013
MINNORM_LLL = 2302.18
SCALE, M_EMB, MSAMP, BETA, DELTA = 12, 10, 33, 10, 0.99
D = n + MSAMP + 1


def box(ax, x, y, w, h, title, body, colors, tfs=9.0, bfs=7.6):
    fc, ec = colors
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.005,rounding_size=0.010",
                                fc=fc, ec=ec, lw=1.4))
    ax.text(x + w / 2, y + h - 0.028, title, ha="center", va="top", fontsize=tfs,
            fontweight="bold", color=ec)
    ax.text(x + w / 2, y + h * 0.40, body, ha="center", va="center", fontsize=bfs, color="#222")


def arrow(ax, x1, y1, x2, y2, color="#444", rad=0.0, lw=1.3):
    ax.add_patch(FancyArrowPatch((x1, y1), (x2, y2), arrowstyle="-|>", mutation_scale=13,
                                 lw=lw, color=color, shrinkA=1, shrinkB=1,
                                 connectionstyle=f"arc3,rad={rad}"))


# ---------------- 07 attack chain ----------------
fig, ax = plt.subplots(figsize=(14.8, 8.4))
ax.set_xlim(0, 1)
ax.set_ylim(0, 1)
ax.axis("off")
ax.text(0.02, 0.975, "Clearloom: from the advertiser SPA to the sealed benchmark",
        fontsize=12.5, fontweight="bold", color=NAVY)

box(ax, 0.02, 0.58, 0.215, 0.30, "edge + Flask app (:7000)",
    "operator console gate\n"
    "plain /api/v2/operator/... -> 403\n"
    "encoded path reaches Flask\n"
    "advertiser session is enough\n\n"
    "validate.py allowlist:\n"
    "urlparse(url).hostname", BLUE, tfs=9.0, bfs=7.4)
box(ax, 0.275, 0.58, 0.215, 0.30, "validate_registry_url",
    "urlparse sees\n"
    "  hostname =\n"
    "  registry.clearloom-...\n"
    "  -> allowlisted\n\n"
    "requests.post sends to\n"
    "  http://coord:8002/<path>", ORANGE, tfs=9.0, bfs=7.4)
box(ax, 0.53, 0.58, 0.215, 0.30, "coordinator coord:8002",
    "/reconcile default:\n"
    "  verbose hint -> mode:\n"
    "  attestation_verify\n\n"
    "mode=attestation_verify\n"
    "subject=benchmark\n"
    "-> attestation_bundle", PURPLE, tfs=9.0, bfs=7.4)
box(ax, 0.785, 0.58, 0.195, 0.30, "LWE bundle",
    "n=100  m=130\n"
    "q=1048583\n"
    "e_bound=16\n"
    "s in {-1,0,1}^100\n\n"
    "sealed_flag\n"
    "ct 72 hex / tag 32 hex", GREEN, tfs=9.0, bfs=7.4)
arrow(ax, 0.235, 0.73, 0.275, 0.73, color="#3b6ea5", lw=1.6)
arrow(ax, 0.49, 0.73, 0.53, 0.73, color="#b9770e", lw=1.6)
arrow(ax, 0.745, 0.73, 0.785, 0.73, color="#7d3c98", lw=1.6)
ax.text(0.255, 0.752, "encoded", ha="center", fontsize=7.2, color="#3b6ea5",
        bbox=dict(fc="white", ec="none", alpha=0.9, pad=1))
ax.text(0.510, 0.752, "SSRF", ha="center", fontsize=7.2, color="#b9770e",
        bbox=dict(fc="white", ec="none", alpha=0.9, pad=1))
ax.text(0.765, 0.752, "POST", ha="center", fontsize=7.2, color="#7d3c98",
        bbox=dict(fc="white", ec="none", alpha=0.9, pad=1))

# lower row: lattice -> unseal -> flag
box(ax, 0.275, 0.16, 0.31, 0.30, "LLL + BKZ on the q-ary lattice",
    "d = n + 33 + 1 = 134\n"
    "scale = 12, M = 10, beta = 10\n"
    "first 33 rows of (A, b)\n\n"
    "target = (scale*s, e, M)\n"
    "norm 145.3 vs LLL min 2302.18\n"
    "found in 4.32 s (TIO wall 6.01 s)", GREEN, tfs=9.0, bfs=7.4)
box(ax, 0.625, 0.16, 0.20, 0.30, "attest_seal.unseal",
    "serialize(s) =\n"
    "  u16 len + 100 signed bytes\n"
    "HKDF-SHA256\n"
    "  info=clearloom-...-v1\n"
    "  -> key 32 + nonce 12\n"
    "ChaCha20-Poly1305", RED, tfs=9.0, bfs=7.4)
box(ax, 0.855, 0.16, 0.125, 0.30, "flag",
    "AEAD tag\n"
    "verifies\n\n"
    "th3_cl34n_\n"
    "r00m_w4s_\n"
    "n3v3r_cl34n", ORANGE, tfs=9.0, bfs=7.6)
arrow(ax, 0.69, 0.58, 0.50, 0.46, color="#1e8449", rad=-0.15, lw=1.6)
ax.text(0.595, 0.525, "recover s\n(max residual 16 = bound)", ha="center", va="center", fontsize=7.0,
        color="#1e8449", bbox=dict(fc="white", ec="none", alpha=0.85, pad=1))
arrow(ax, 0.585, 0.31, 0.625, 0.31, color="#1e8449", lw=1.6)
arrow(ax, 0.825, 0.31, 0.855, 0.31, color="#c0392b", lw=1.6)
ax.text(0.84, 0.34, "s", ha="center", fontsize=8, color="#c0392b", fontweight="bold")
ax.text(0.605, 0.34, "s", ha="center", fontsize=8, color="#1e8449", fontweight="bold")

ax.text(0.02, 0.075,
        "Two decoys sit on the way: _audit.benchmark_ref = flag{not_here_keep_reducing} and the continuation token, which "
        "POST /api/v2/registry/continue answers with flag{audit_trail_is_not_the_benchmark}. Neither opens the seal.",
        fontsize=7.6, color="#444")
fig.tight_layout()
fig.savefig(os.path.join(OUT, "07-chain.png"), dpi=140)
plt.close(fig)
print("saved 07-chain.png")


# ---------------- 08 SSRF differential ----------------
fig = plt.figure(figsize=(14.4, 6.6))
gs = fig.add_gridspec(1, 2, width_ratios=[1.0, 1.0], wspace=0.14)
ax = fig.add_subplot(gs[0])
ax.set_xlim(0, 1)
ax.set_ylim(0, 1)
ax.axis("off")
ax.set_title("what validate_registry_url sees (urllib.parse)", color="#b9770e", fontsize=10.8)
url = "http://coord:8002\\@registry.clearloom-attest.example/../healthz"
ax.text(0.02, 0.92, "url =", fontsize=8.6, color="#555", family="monospace")
ax.text(0.02, 0.80, url, fontsize=10.0, family="monospace", color="#111",
        bbox=dict(fc="#fff8ec", ec="#b9770e", lw=1.0, pad=5), wrap=True)
rows = [("scheme", "http"),
        ("netloc", "coord:8002\\@registry.clearloom-attest.example"),
        ("hostname", "registry.clearloom-attest.example"),
        ("path", "/../healthz")]
y = 0.60
for k, v in rows:
    ax.text(0.03, y, k, fontsize=9.0, color="#555", family="monospace")
    col = "#1e8449" if k == "hostname" else "#222"
    ax.text(0.26, y, v, fontsize=8.4, color=col, family="monospace")
    y -= 0.105
ax.add_patch(FancyBboxPatch((0.02, 0.13), 0.94, 0.12, boxstyle="round,pad=0.005,rounding_size=0.02",
                            fc="#e9f7ef", ec="#1e8449", lw=1.3))
ax.text(0.49, 0.19, "hostname in REGISTRY_ALLOWLIST -> True, host", ha="center", va="center",
        fontsize=9.2, color="#1e8449", fontweight="bold")

ax2 = fig.add_subplot(gs[1])
ax2.set_xlim(0, 1)
ax2.set_ylim(0, 1)
ax2.axis("off")
ax2.set_title("what requests actually sends (urllib3)", color="#c0392b", fontsize=10.8)
ax2.text(0.02, 0.92, "PreparedRequest.prepare_url(url):", fontsize=8.6, color="#555", family="monospace")
ax2.text(0.02, 0.78, "http://coord:8002/healthz", fontsize=11.5, family="monospace", color="#111",
         bbox=dict(fc="#fdecea", ec="#c0392b", lw=1.0, pad=5))
rows2 = [("connect host", "coord"),
         ("connect port", "8002"),
         ("request path", "/healthz"),
         ("POST /healthz", "405 method_not_allowed")]
y = 0.58
for k, v in rows2:
    ax2.text(0.03, y, k, fontsize=9.0, color="#555", family="monospace")
    ax2.text(0.33, y, v, fontsize=8.6, color="#222", family="monospace")
    y -= 0.105
ax2.add_patch(FancyBboxPatch((0.02, 0.13), 0.94, 0.12, boxstyle="round,pad=0.005,rounding_size=0.02",
                             fc="#fdecea", ec="#c0392b", lw=1.3))
ax2.text(0.49, 0.19, "POST lands on the internal coordinator", ha="center", va="center",
         fontsize=9.2, color="#c0392b", fontweight="bold")
arrow(ax2, 0.90, 0.70, 0.90, 0.27, color="#c0392b", lw=1.4)
fig.suptitle("SSRF allowlist bypass: the validator parses the URL differently from the HTTP client",
             fontsize=12.2)
fig.subplots_adjust(left=0.03, right=0.97, top=0.84, bottom=0.08)
fig.savefig(os.path.join(OUT, "08-ssrf.png"), dpi=140)
plt.close(fig)
print("saved 08-ssrf.png")


# ---------------- 09 LWE residuals + secret ----------------
fig = plt.figure(figsize=(14.4, 5.8))
gs = fig.add_gridspec(1, 2, width_ratios=[1.55, 1.0], wspace=0.18)
ax = fig.add_subplot(gs[0])
vals = list(range(-eb, eb + 1))
cnt = collections.Counter(res)
heights = [cnt.get(v, 0) for v in vals]
cols = ["#c0392b" if abs(v) == eb else "#3b6ea5" for v in vals]
ax.bar(vals, heights, color=cols, edgecolor="#333", lw=0.5, width=0.82)
ax.axvline(-eb, color="#c0392b", ls="--", lw=1.1)
ax.axvline(eb, color="#c0392b", ls="--", lw=1.1)
ax.set_xlim(-eb - 0.8, eb + 0.8)
ax.set_ylim(0, 11.5)
ax.set_xticks(range(-16, 17, 2))
ax.set_xlabel("e_i = (b_i - <A_i, s>) mod q, centered")
ax.set_ylabel("count (out of 130 samples)")
ax.set_title("Residuals of the recovered s over all 130 samples", color=NAVY, fontsize=10.6)
ax.grid(axis="y", alpha=0.25)
ax.text(0.015, 0.975, "max |e_i| = %d   bound = %d   all 130 rows pass" % (maxe, eb),
        transform=ax.transAxes, fontsize=8.8, color="#c0392b", fontweight="bold", va="top")
ax.text(0.015, 0.895, "histogram is flat-ish over [-16, 16], like the uniform error used to generate b",
        transform=ax.transAxes, fontsize=7.8, color="#444", va="top")

ax2 = fig.add_subplot(gs[1])
sc = collections.Counter(svec)
labels = ["-1", "0", "1"]
counts = [sc.get(-1, 0), sc.get(0, 0), sc.get(1, 0)]
bars = ax2.bar(labels, counts, color=["#b9770e", "#566573", "#1e8449"], edgecolor="#333", lw=0.7, width=0.55)
for b, c in zip(bars, counts):
    ax2.text(b.get_x() + b.get_width() / 2, c + 0.8, str(c), ha="center", fontsize=9.5, fontweight="bold")
ax2.set_ylim(0, 45)
ax2.set_xlabel("s_j")
ax2.set_ylabel("coordinates (n = 100)")
ax2.set_title("Recovered ternary secret s", color=NAVY, fontsize=10.6)
ax2.grid(axis="y", alpha=0.25)
ax2.text(0.5, -0.22, "|s|^2 = 65, |e|^2 = %d, target norm = %.1f" % (sum(x * x for x in res), math.sqrt(SCALE ** 2 * sum(x * x for x in svec) + sum(x * x for x in res) + M_EMB ** 2)),
         transform=ax2.transAxes, ha="center", fontsize=8.4, color="#333")
fig.suptitle("After BKZ-10: every residual is inside the e_bound = 16 box, so s is the real secret",
             fontsize=12.0)
fig.subplots_adjust(left=0.055, right=0.975, top=0.84, bottom=0.18)
fig.savefig(os.path.join(OUT, "09-lwe.png"), dpi=140)
plt.close(fig)
print("saved 09-lwe.png")


# ---------------- 10 lattice basis + norms ----------------
target_norm = math.sqrt(SCALE ** 2 * sum(x * x for x in svec) + sum(x * x for x in res) + M_EMB ** 2)
det = (SCALE ** n) * (q ** MSAMP) * M_EMB
det_root = det ** (1.0 / D)
gh = math.sqrt(D / (2 * math.pi * math.e)) * det_root

fig = plt.figure(figsize=(14.6, 6.6))
gs = fig.add_gridspec(1, 2, width_ratios=[1.35, 1.0], wspace=0.16)
ax = fig.add_subplot(gs[0])
ax.set_xlim(0, 1)
ax.set_ylim(0, 1)
ax.axis("off")
ax.set_title("lattice basis (rows 0..133, columns 0..133)", color=NAVY, fontsize=10.6, loc="left")
# column boundaries: n=100 of 134, m'=33, 1
x0, x1 = 0.08, 0.96
cw = (x1 - x0) / D
cn = n * cw
cm = MSAMP * cw
c1 = cw
# row bands (top to bottom): n rows, m' rows, 1 row
ytop = 0.91
hn = 0.42
hm = 0.20
h1 = 0.09
# secret rows
ax.add_patch(Rectangle((x0, ytop - hn), cn, hn, fc="#e8f1fb", ec="#3b6ea5", lw=1.0))
ax.add_patch(Rectangle((x0 + cn, ytop - hn), cm, hn, fc="#fef5e7", ec="#b9770e", lw=1.0))
ax.text(x0 + cn / 2, ytop - hn / 2, "scale * I_n   (100 x 100)", ha="center", va="center", fontsize=8.4, color="#3b6ea5")
ax.text(x0 + cn + cm / 2, ytop - hn / 2, "A^T\n(100 x 33)", ha="center", va="center", fontsize=8.2, color="#b9770e")
ax.text(x0 - 0.01, ytop - hn / 2, "rows\n0..99", ha="right", va="center", fontsize=7.6, color="#555", family="monospace")
# modulus rows
ym = ytop - hn - 0.015
ax.add_patch(Rectangle((x0, ym - hm), cn, hm, fc="#f2f3f4", ec="#566573", lw=1.0))
ax.add_patch(Rectangle((x0 + cn, ym - hm), cm, hm, fc="#f4ecf7", ec="#7d3c98", lw=1.0))
ax.text(x0 + cn / 2, ym - hm / 2, "0", ha="center", va="center", fontsize=9, color="#566573")
ax.text(x0 + cn + cm / 2, ym - hm / 2, "q * I_33", ha="center", va="center", fontsize=8.4, color="#7d3c98")
ax.text(x0 - 0.01, ym - hm / 2, "rows\n100..132", ha="right", va="center", fontsize=7.6, color="#555", family="monospace")
# embedding row
ye = ym - hm - 0.015
ax.add_patch(Rectangle((x0, ye - h1), cn, h1, fc="#f2f3f4", ec="#566573", lw=1.0))
ax.add_patch(Rectangle((x0 + cn, ye - h1), cm, h1, fc="#e9f7ef", ec="#1e8449", lw=1.0))
ax.add_patch(Rectangle((x0 + cn + cm, ye - h1), c1, h1, fc="#fdecea", ec="#c0392b", lw=1.0))
ax.text(x0 + cn / 2, ye - h1 / 2, "0", ha="center", va="center", fontsize=9, color="#566573")
ax.text(x0 + cn + cm / 2, ye - h1 / 2, "b", ha="center", va="center", fontsize=8.4, color="#1e8449")
ax.text(x0 + cn + cm + c1 / 2, ye - h1 / 2, "M", ha="center", va="center", fontsize=8.0, color="#c0392b")
ax.text(x0 - 0.01, ye - h1 / 2, "row\n133", ha="right", va="center", fontsize=7.6, color="#555", family="monospace")
# column labels
ax.text(x0 + cn / 2, 0.925, "n = 100", ha="center", fontsize=8.2, color="#3b6ea5")
ax.text(x0 + cn + cm / 2, 0.925, "m' = 33", ha="center", fontsize=8.2, color="#b9770e")
ax.text(x0 + cn + cm + c1 / 2, 0.925, "1", ha="center", fontsize=8.2, color="#c0392b")
# target formula
ax.add_patch(FancyBboxPatch((0.05, 0.015), 0.91, 0.135, boxstyle="round,pad=0.008,rounding_size=0.02",
                            fc="#f8f9fa", ec="#566573", lw=1.1))
ax.text(0.505, 0.108, "sum_j s_j * row_j  -  row_133  =  ( scale*s ,  A*s - b ,  -M )  =  ( scale*s ,  e ,  -M )",
        ha="center", va="center", fontsize=8.8, family="monospace", color="#111")
ax.text(0.505, 0.048, "q*I_33 rows clear the A*s multiples mod q; scale and M keep s and the embedding balanced",
        ha="center", va="center", fontsize=7.6, color="#555")

ax2 = fig.add_subplot(gs[1])
names = ["target\n(scale*s, e, M)", "Gaussian heuristic\n~553", "LLL-reduced\nmin norm", "q"]
vals = [target_norm, gh, MINNORM_LLL, q]
cols = ["#1e8449", "#b9770e", "#c0392b", "#566573"]
bars = ax2.bar(range(4), vals, color=cols, edgecolor="#333", lw=0.7, width=0.62)
ax2.set_yscale("log")
ax2.set_ylim(50, 5e6)
for i, v in enumerate(vals):
    ax2.text(i, v * 1.18, ("%.1f" % v) if v < 1e4 else ("%.0f" % v), ha="center", fontsize=8.8, fontweight="bold")
ax2.set_xticks(range(4))
ax2.set_xticklabels(names, fontsize=8.0)
ax2.set_ylabel("Euclidean norm (log scale)")
ax2.set_title("Target vs the lattice at d = 134", color=NAVY, fontsize=10.6)
ax2.grid(axis="y", alpha=0.25, which="both")
ax2.text(0.02, 0.965, "d = 134, scale = 12, M = 10, beta = 10, delta = 0.99",
         transform=ax2.transAxes, fontsize=8.0, color="#333")
fig.suptitle("Primal uSVP embedding on the first 33 samples: a 134-dim lattice with a 145.3-norm target",
             fontsize=12.0)
fig.subplots_adjust(left=0.045, right=0.975, top=0.85, bottom=0.14)
fig.savefig(os.path.join(OUT, "10-lattice.png"), dpi=140)
plt.close(fig)
print("saved 10-lattice.png, target=%.2f gh=%.2f" % (target_norm, gh))


# ---------------- 11 BKZ timeline ----------------
fig, ax = plt.subplots(figsize=(13.6, 6.2))
events = [(0.0, "start", 0.0, "#566573"),
          (T_LLL0, "LLL0 done\ndelta 0.75", 1.0, "#3b6ea5"),
          (T_LLL099, "LLL099 done\ndelta 0.99", 2.0, "#3b6ea5"),
          (T_TOUR1, "tour 1: ins=88\nminnorm=2302.18", 3.0, "#b9770e"),
          (T_FOUND, "FOUND: tour 2, k=110\nins=156, maxe=16", 4.0, "#1e8449")]
for t, lab, y, col in events:
    ax.plot([t], [y], marker="o", ms=9, mfc=col, mec="white", mew=1.5, zorder=5)
    ax.vlines(t, 0, y, color=col, lw=1.2, ls=":")
    ax.text(t + 0.12, y + 0.12, lab, fontsize=8.6, color=col, fontweight="bold", va="bottom")
ax.axvline(T_WALL, color="#566573", ls="--", lw=1.2)
ax.text(T_WALL - 0.05, 4.55, "TIO wall 6.013 s", ha="right", fontsize=8.4, color="#566573")
ax.set_xlim(-0.2, T_WALL + 0.35)
ax.set_ylim(0, 5.5)
ax.set_xlabel("elapsed time inside the C++ solver (seconds)")
ax.set_yticks([])
ax.set_title("BKZ-10 run on the 134-dim sublattice: the secret appears in tour 2, 4.32 s in",
             color=NAVY, fontsize=11.2)
ax.grid(axis="x", alpha=0.25)
ax.text(0.012, 0.96,
        "Parameters sent on stdin: n=100, m'=33, q=1048583, e_bound=16, M=10, scale=12; then beta=10, delta=0.99, 45 s, 300000 nodes.\n"
        "TIO reports Real 6.013 s / User 5.770 s / CPU 98.99 %. The S: line gives all 100 coordinates of s.",
        transform=ax.transAxes, fontsize=7.8, color="#444", va="top",
        bbox=dict(fc="#f8f9fa", ec="#bbb", lw=0.7, pad=4))
fig.tight_layout()
fig.savefig(os.path.join(OUT, "11-bkz.png"), dpi=140)
plt.close(fig)
print("saved 11-bkz.png")
