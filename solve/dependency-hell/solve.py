#!/usr/bin/env python3
# dependency-hell: resolve flagchecker[strict] on CPython 3.9.18 / linux-x86_64
# and read the 288 flag-bit packages.
import io, sys, zipfile, itertools
from collections import defaultdict
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name as cn
from packaging.version import Version
from packaging.markers import default_environment

ZIP = sys.argv[1] if len(sys.argv) > 1 else "dependency-hell.zip"
ENV = default_environment()
ENV.update({"python_version": "3.9", "python_full_version": "3.9.18", "implementation_version": "3.9.18",
            "sys_platform": "linux", "platform_machine": "x86_64", "platform_system": "Linux",
            "os_name": "posix", "platform_python_implementation": "CPython"})

def load_index(zp):
    z = zipfile.ZipFile(zp)
    P = defaultdict(list)
    for n in z.namelist():
        if not n.endswith(".whl"):
            continue
        wz = zipfile.ZipFile(io.BytesIO(z.read(n)))
        md = [m for m in wz.namelist() if m.endswith(".dist-info/METADATA")][0]
        hdr, rd = [], []
        for line in wz.read(md).decode("utf-8").splitlines():
            if line[:1] in (" ", "\t") and hdr:
                hdr[-1][1] += " " + line.strip()
            elif ":" in line:
                k, v = line.split(":", 1)
                hdr.append([k.strip(), v.strip()])
        name = ver = None
        for k, v in hdr:
            if k == "Name": name = v
            elif k == "Version": ver = v
            elif k == "Requires-Dist": rd.append(v)
        P[cn(name)].append({"version": ver, "rd": rd})
    for p in P:
        P[p].sort(key=lambda w: Version(w["version"]))
    return P

P = load_index(ZIP)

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
bits = sorted(p for p in P if p.startswith("flag-bit"))
hubs = sorted(p for p in P if len(P[p]) == 49)
mid = sorted(p for p in P if len(P[p]) == 61)
child = sorted(p for p in P if len(P[p]) == 6)

print("[1] index: %d wheels, %d packages" % (sum(len(v) for v in P.values()), len(P)))
print("      flagchecker           %2d version    %d deps, %d of them behind extra == \"strict\""
      % (len(P["flagchecker"]), len(active_deps(P["flagchecker"][0], "strict")),
         sum(1 for r in P["flagchecker"][0]["rd"] if "strict" in str(Requirement(r).marker))))
print("      flag-bit-000..287   288 packages x  2 versions   (bit 0 / 1)")
print("      leaves              %3d packages x  7 versions   (no dependencies)" % len(leaves))
print("      hubs                %3d packages x 49 versions   (pin 2 leaves + 7 flag-bits)" % len(hubs))
print("      tables              %3d packages x 61 versions   (pin 3 leaves + one child)" % len(mid))
print("      children            %3d packages x  6 versions   (2 deps, each allows 5 of 7)" % len(child))

# ---- three-leaf tables from the 61-version packages ----
lid = {p: i for i, p in enumerate(leaves)}
tables = []
for p in mid:
    scope = None
    tabs = set()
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
    return len(tabs) == 49 and all(len(set((t[i], t[j]) for t in tabs)) == 49
                                   for i, j in ((0, 1), (0, 2), (1, 2)))

latin = [t for t in tables if is_latin(t[1])]
odd = [t for t in tables if not is_latin(t[1])]
print("\n[2] %d three-leaf tables, 49 allowed triples each" % len(tables))
print("      %d are Latin squares (every pair of leaves fixes the third)" % len(latin))
print("      %d are not: one (a,b) cell is free in c, the rest is a 6x6 Latin square" % len(odd))
print("      non-Latin ones: %s" % ", ".join(t[2] for t in odd))
print("      (same 10 packages that sit behind extra == \"strict\")")

# ---- Z/7 isotopy of the Latin tables ----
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

coords = {}   # leaf -> {version index: Z/7 coordinate}
eqs = []
for scope, tabs, p in latin:
    al, be, g = fit(tabs)
    for lf, loc in zip(scope, (al, be, g)):
        if lf not in coords:
            coords[lf] = loc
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

print("\n[3] every Latin table is an isotope of Z/7:  g(c) = alpha(a) + beta(b)  (mod 7)")
print("      one global coordinate per leaf, each table -> one linear equation mod 7")

n = len(leaves)
rows = []
for scope, ua, wa, ub, wb, uc, wc in eqs:
    r = [0] * (n + 1)
    r[lid[scope[0]]] = (-ua) % 7
    r[lid[scope[1]]] = (-ub) % 7
    r[lid[scope[2]]] = uc % 7
    r[n] = (wa + wb - wc) % 7
    rows.append(r)
inv = {1: 1, 2: 4, 3: 5, 4: 2, 5: 3, 6: 6}
piv, r = [], 0
for c in range(n):
    pr = next((i for i in range(r, len(rows)) if rows[i][c] % 7), None)
    if pr is None:
        continue
    rows[r], rows[pr] = rows[pr], rows[r]
    iv = inv[rows[r][c] % 7]
    rows[r] = [(x * iv) % 7 for x in rows[r]]
    for i in range(len(rows)):
        if i != r and rows[i][c] % 7:
            f = rows[i][c] % 7
            rows[i] = [(a - f * b) % 7 for a, b in zip(rows[i], rows[r])]
    piv.append(c); r += 1
free = [c for c in range(n) if c not in set(piv)]
print("      %d equations, rank %d, %d free variables -> %d candidates"
      % (len(rows), r, len(free), 7 ** len(free)))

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
    if all(tuple(back[lf][x[lid[lf]]] for lf in scope) in allowed[ti]
           for ti, (scope, tabs, p) in enumerate(tables)):
        sols.append(x)
print("      candidates satisfying all %d tables: %d" % (len(tables), len(sols)))
x = sols[0]

chosen = {lf: P[lf][back[lf][x[lid[lf]]]]["version"] for lf in leaves}

# ---- 61-version packages and their children ----
for p in mid:
    for w in P[p]:
        pins, ch = {}, None
        for t, spec in active_deps(w):
            if t.startswith("flag-bit"):
                continue
            c = cands(t, spec)
            if len(P[t]) == 7:
                pins[t] = P[t][c[0]]["version"]
            else:
                ch = (t, P[t][c[0]]["version"])
        if not all(chosen.get(t) == v for t, v in pins.items()):
            continue
        cw = next(z for z in P[ch[0]] if z["version"] == ch[1])
        if all(spec.contains(Version(chosen[t]), prereleases=False)
               for t, spec in active_deps(cw) if not t.startswith("flag-bit")):
            chosen[p], chosen[ch[0]] = w["version"], ch[1]
            break

# ---- 49-version hubs carry the flag bits ----
bitval = {}
for h in hubs:
    for w in P[h]:
        pins, bp = {}, []
        for t, spec in active_deps(w):
            c = cands(t, spec)
            if t.startswith("flag-bit"):
                bp.append((t, P[t][c[0]]["version"]))
            else:
                pins[t] = P[t][c[0]]["version"]
        if all(chosen.get(t) == v for t, v in pins.items()):
            chosen[h] = w["version"]
            bitval.update({b: int(v) for b, v in bp})
            break

chosen["flagchecker"] = P["flagchecker"][0]["version"]
for b, v in bitval.items():
    chosen[b] = str(v)

bad = 0
for p, v in chosen.items():
    w = next(z for z in P[p] if z["version"] == v)
    for t, spec in active_deps(w, "strict" if p == "flagchecker" else ""):
        if t not in chosen or not spec.contains(Version(chosen[t]), prereleases=False):
            bad += 1
            print("      VIOLATION %s %s -> %s %s" % (p, v, t, chosen.get(t)))
print("\n[4] resolution: %d/%d packages pinned, %d Requires-Dist violations" % (len(chosen), len(P), bad))
print("      flag-bit-000..287 resolved: %d/288" % len(bitval))

sb = "".join(str(bitval["flag-bit-%03d" % i]) for i in range(288))
for i in range(0, 288, 96):
    print("      bits[%3d:%3d] %s" % (i, i + 96, sb[i:i + 96]))
print("      " + "".join(chr(int(sb[i:i + 8], 2)) for i in range(0, 288, 8)))
print("\n    >>> " + "".join(chr(int(sb[i:i + 8], 2)) for i in range(0, 288, 8)))
