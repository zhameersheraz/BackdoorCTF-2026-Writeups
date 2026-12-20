#!/usr/bin/env python3
"""Extract the 6 keypad dwell fingerprints from each captured session and cluster them."""
import numpy as np
import csi
from seg8 import load_sess

SESS = ["callsA", "callsC", "callsD", "callsE", "callsF", "callsG", "calls"]


def wrapd(a, b):
    return (a - b + 180) % 360 - 180


def measure(nm, M=300):
    S = load_sess(nm)
    acc, acc2 = csi.avg_traj(S, M)
    k = np.ones(15) / 15
    z1 = np.convolve(np.r_[acc[-7:], acc, acc[:7]], k, "valid")
    z2 = np.convolve(np.r_[acc2[-7:], acc2, acc2[:7]], k, "valid")
    q1 = np.degrees(np.angle(z1))
    q2 = np.degrees(np.angle(z2))
    sp = np.array([abs(wrapd(q1[i], q1[(i + 1) % M])) + abs(wrapd(q2[i], q2[(i + 1) % M])) for i in range(M)])
    sps = np.convolve(np.r_[sp[-6:], sp, sp[:6]], np.ones(13) / 13, "valid")
    best = None
    for o in np.arange(5.0, 28.0, 0.25):
        tot = sum(sps[int(round(o + 39 * j)) % M] for j in range(8))
        if best is None or tot < best[0]:
            best = (tot, o)
    o = best[1]
    u1 = acc / np.abs(acc)
    u2 = acc2 / np.abs(acc2)
    out = []
    for j in range(8):
        c = int(round(o + 39 * j)) % M
        idx = [(c + d) % M for d in range(-6, 7)]
        a = u1[idx].mean()
        b = u2[idx].mean()
        out.append((int(c), float(np.degrees(np.angle(a))), float(np.degrees(np.angle(b))), float(abs(a)), float(abs(b))))
    return o, out


def cmean(cl):
    a = np.radians([p[0] for p in cl])
    b = np.radians([p[1] for p in cl])
    return float(np.degrees(np.angle(np.exp(1j * a).mean()))), float(np.degrees(np.angle(np.exp(1j * b).mean())))


def cdist(c1, c2):
    m1 = cmean(c1)
    m2 = cmean(c2)
    return float(np.hypot(wrapd(m1[0], m2[0]), wrapd(m1[1], m2[1])))


if __name__ == "__main__":
    pts = []
    print("== per-session dwells (bin: ph1, ph2, |R|)")
    for nm in SESS:
        o, d = measure(nm)
        print(f"{nm:7s} grid_offset={o:5.2f}  home=({d[0][1]:6.1f},{d[0][2]:6.1f})")
        for j in range(1, 7):
            c, p1, p2, r1, r2 = d[j]
            print(f"    digit {j} @bin {c:3d}: ({p1:6.1f}, {p2:6.1f})  |R|={r1:.2f}/{r2:.2f}")
            pts.append((p1, p2, nm, j))
        print(f"    home  @bin {d[7][0]:3d}: ({d[7][1]:6.1f}, {d[7][2]:6.1f})")
    cl = [[p] for p in pts]
    while True:
        best = None
        for i in range(len(cl)):
            for j in range(i + 1, len(cl)):
                dd = cdist([(p[0], p[1]) for p in cl[i]], [(p[0], p[1]) for p in cl[j]])
                if best is None or dd < best[0]:
                    best = (dd, i, j)
        if best is None or best[0] > 22:
            break
        _, i, j = best
        cl[i] = cl[i] + cl[j]
        del cl[j]
    cl.sort(key=lambda c: -len(c))
    print(f"\n== {len(cl)} fingerprint clusters (circular distance < 22 deg)")
    for k, c in enumerate(cl):
        m = cmean([(p[0], p[1]) for p in c])
        members = " ".join(f"{p[2]}:{p[3]}" for p in c)
        print(f"  K{k}: ({m[0]:6.1f}, {m[1]:6.1f}) n={len(c)}  [{members}]")
