#!/usr/bin/env python3
"""Generate the real analysis figures for the dependency-hell writeup."""
import os, pickle, itertools
from collections import defaultdict
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name as cn
from packaging.version import Version
from packaging.markers import default_environment

OUT = "C:/Users/ASUS/Downloads/BackdoorCTF_2026/writeups/dependency-hell/assets"
os.makedirs(OUT, exist_ok=True)
plt.rcParams.update({"font.size": 10, "axes.titlesize": 11})

ENV = default_environment()
ENV.update({"python_version": "3.9", "python_full_version": "3.9.18", "implementation_version": "3.9.18",
            "sys_platform": "linux", "platform_machine": "x86_64", "platform_system": "Linux",
            "os_name": "posix", "platform_python_implementation": "CPython"})

P = pickle.load(open("meta2.pkl", "rb"))


def active_deps(w, extra=""):
    out = []
    for r in w["rd"]:
        req = Requirement(r)
        if req.marker is not None:
            e = dict(ENV); e["extra"] = extra
            if not req.marker.evaluate(e):
                continue
        out.append((cn(req.name), req.specifier))
    return out


def cands(t, spec):
    return [j for j in range(len(P[t])) if spec.contains(Version(P[t][j]["version"]), prereleases=False)]


leaves = sorted(p for p in P if len(P[p]) == 7 and not p.startswith("flag-bit"))
mid = sorted(p for p in P if len(P[p]) == 61)
lid = {p: i for i, p in enumerate(leaves)}

tables = []
for p in mid:
    scope, tabs = None, set()
    for w in P[p]:
        pins, ch = {}, None
        for t, spec in active_deps(w):
            if t.startswith("flag-bit"):
                continue
            c = cands(t, spec)
            if len(P[t]) == 7:
                pins[t] = c[0]
            else:
                ch = (t, c[0])
        cw = P[ch[0]][ch[1]]
        masks = {}
        for t2, spec2 in active_deps(cw):
            if not t2.startswith("flag-bit"):
                masks[t2] = set(cands(t2, spec2))
        if all(pins[t2] in s for t2, s in masks.items()):
            lv = tuple(sorted(pins))
            scope = scope or lv
            tabs.add(tuple(pins[l] for l in lv))
    tables.append((scope, sorted(tabs), p))


def is_latin(tabs):
    return len(tabs) == 49 and all(len(set((t[i], t[j]) for t in tabs)) == 49 for i, j in ((0, 1), (0, 2), (1, 2)))


latin = [t for t in tables if is_latin(t[1])]


def fit(tabs):
    L = {(a, b): c for a, b, c in tabs}
    g = {L[(0, b)]: b for b in range(7)}
    be = {b: g[L[(0, b)]] for b in range(7)}
    al = {a: g[L[(a, 0)]] for a in range(7)}
    if not all((al[a] + be[b]) % 7 == g[c] for a, b, c in tabs):
        for perm in itertools.permutations(range(7)):
            g = {L[(0, b)]: perm[b] for b in range(7)}
            be = {b: g[L[(0, b)]] for b in range(7)}
            al = {a: g[L[(a, 0)]] for a in range(7)}
            if all((al[a] + be[b]) % 7 == g[c] for a, b, c in tabs):
                break
    return al, be, g


coords, eqs = {}, []
for scope, tabs, p in latin:
    al, be, g = fit(tabs)
    for lf, loc in zip(scope, (al, be, g)):
        coords.setdefault(lf, loc)
    am = []
    for lf, loc in zip(scope, (al, be, g)):
        cg = coords[lf]
        for u in range(1, 7):
            w = (loc[0] - u * cg[0]) % 7
            if all((u * cg[v] + w) % 7 == loc[v] for v in range(7)):
                break
        am.append((u, w))
    (ua, wa), (ub, wb), (uc, wc) = am
    eqs.append((scope, ua, wa, ub, wb, uc, wc))

n = len(leaves)
rows = []
for scope, ua, wa, ub, wb, uc, wc in eqs:
    r = [0] * (n + 1)
    r[lid[scope[0]]] = (-ua) % 7
    r[lid[scope[1]]] = (-ub) % 7
    r[lid[scope[2]]] = uc % 7
    r[n] = (wa + wb - wc) % 7
    rows.append(r)
raw_rows = [r[:] for r in rows]
inv = {1: 1, 2: 4, 3: 5, 4: 2, 5: 3, 6: 6}
piv, rr = [], 0
for c in range(n):
    pr = next((i for i in range(rr, len(rows)) if rows[i][c] % 7), None)
    if pr is None:
        continue
    rows[rr], rows[pr] = rows[pr], rows[rr]
    iv = inv[rows[rr][c] % 7]
    rows[rr] = [(x * iv) % 7 for x in rows[rr]]
    for i in range(len(rows)):
        if i != rr and rows[i][c] % 7:
            f = rows[i][c] % 7
            rows[i] = [(a - f * b) % 7 for a, b in zip(rows[i], rows[rr])]
    piv.append(c); rr += 1
free = [c for c in range(n) if c not in set(piv)]
print("eqs", len(rows), "rank", rr, "free", len(free))

# ---------------- 05 Latin square + linear system sparsity ----------------
scope0, tabs0, p0 = latin[0]
al, be, g = fit(tabs0)
grid = np.zeros((7, 7), dtype=int)
for a in range(7):
    for b in range(7):
        grid[a, b] = (al[a] + be[b]) % 7

fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12.8, 5.4), constrained_layout=True,
                               gridspec_kw={"width_ratios": [1.0, 1.35]})
cmap = plt.get_cmap("tab10")
im = ax1.imshow(grid, cmap="YlGnBu", vmin=-0.5, vmax=6.5)
for a in range(7):
    for b in range(7):
        ax1.text(b, a, str(grid[a, b]), ha="center", va="center", fontsize=11,
                 color="white" if grid[a, b] >= 4 else "#1f3b5c", fontweight="bold")
ax1.set_xticks(range(7)); ax1.set_yticks(range(7))
ax1.set_xlabel("leaf B coordinate  beta(b) mod 7")
ax1.set_ylabel("leaf A coordinate  alpha(a) mod 7")
ax1.set_title(f"Latin table '{p0}'\nall 49 allowed triples = g(c) = alpha(a) + beta(b) mod 7")
ax1.grid(False)

M = np.array([r[:n] for r in raw_rows], dtype=int)
order = sorted(range(len(M)), key=lambda i: tuple(np.nonzero(M[i])[0][:3]))
M = M[order]
mask = np.ones((len(M), n, 4), dtype=float)  # white background
pal = {1: (0.12, 0.31, 0.57, 1), 2: (0.27, 0.55, 0.75, 1), 3: (0.15, 0.65, 0.45, 1),
       4: (0.95, 0.77, 0.25, 1), 5: (0.90, 0.45, 0.20, 1), 6: (0.75, 0.20, 0.20, 1)}
for v, col in pal.items():
    mask[M == v] = col
ax2.imshow(mask, aspect="auto", interpolation="nearest")
for c in free:
    ax2.add_patch(plt.Rectangle((c - 0.5, -0.5), 1, len(M), fill=False, ec="#c0392b", lw=1.6))
ax2.set_xlabel("leaf unknown (255 columns, sorted by leaf name)")
ax2.set_ylabel("Latin-table equation (251 rows, sorted)")
ax2.set_title("Each equation touches 3 leaves; 4 free columns (red)")
ax2.text(0.985, 0.03, f"free: {', '.join(leaves[c] for c in free)}", transform=ax2.transAxes,
         ha="right", va="bottom", fontsize=8, color="#8e2418",
         bbox=dict(fc="white", ec="#c0392b", alpha=0.9, lw=0.7, pad=2))
fig.suptitle("dependency-hell: every Latin table becomes one linear equation over Z/7", fontsize=12)
fig.savefig(f"{OUT}/05-latin.png", dpi=140)
plt.close(fig)
print("saved 05-latin.png")

# ---------------- 06 candidate survival across the 261 tables ----------------
allowed = [set(t[1]) for t in tables]
back = {lf: {c: v for v, c in coords[lf].items()} for lf in leaves}
sols = []
for vals in itertools.product(range(7), repeat=len(free)):
    x = [0] * n
    for c, v in zip(free, vals):
        x[c] = v
    for i, c in enumerate(piv):
        s = rows[i][n]
        for fc in free:
            s = (s - rows[i][fc] * x[fc]) % 7
        x[c] = s
    sols.append(x)
print("solutions of linear system:", len(sols))

surv = []
alive = list(sols)
surv.append(len(alive))
for ti, (scope, tabs, p) in enumerate(tables):
    alive = [x for x in alive if tuple(back[lf][x[lid[lf]]] for lf in scope) in allowed[ti]]
    surv.append(len(alive))
print("survival tail:", surv[-6:])

fig, ax = plt.subplots(figsize=(11.5, 5.0), constrained_layout=True)
ax.step(np.arange(len(surv)), surv, where="post", color="#1f4e79", lw=1.8)
ax.set_yscale("log")
ax.set_xlim(0, len(surv) - 1)
ax.set_ylim(0.7, 4000)
ax.axhline(1, color="#7f8c8d", ls=":", lw=1)
ax.annotate(f"start: 7^4 = 2401 candidates", (0, 2401), xytext=(14, 2500), fontsize=9, color="#1f4e79",
            arrowprops=dict(arrowstyle="->", color="#1f4e79", lw=1))
drop_idx = next(i for i, v in enumerate(surv) if v == 1)
ax.annotate(f"first reaches 1 at table #{drop_idx} of {len(tables)}\n(all remaining {len(tables) - drop_idx} tables hold)",
            (drop_idx, 1), xytext=(drop_idx + 22, 45), fontsize=9, color="#c0392b",
            arrowprops=dict(arrowstyle="->", color="#c0392b", lw=1.1))
ax.set_xlabel("number of tables checked")
ax.set_ylabel("candidates still consistent (log scale)")
fig.suptitle("dependency-hell: 2401 linear-system solutions filtered by the 261 real tables", fontsize=12)
fig.savefig(f"{OUT}/06-search.png", dpi=140)
plt.close(fig)
print("saved 06-search.png")
