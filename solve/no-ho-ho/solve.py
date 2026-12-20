#!/usr/bin/env python3
"""NO HO HO solver: decode the per-connection 6-digit PIN from phy_ring0 CSI, then unlock.

Model (from static calibration files):
  f = 5240 MHz -> lambda = 299.792458/5.24 = 57.2123 mm (free space)
  RX antennas (nvram_cal, mm): lna0 (5,-10), lna1 (39,-10), lna2 (5,40)
  Keys (input_map, 420 dpi, + enclosure_map offset 2.5,-4.5 mm):
    cols x = 13.386, 24.271, 35.157 ; rows y = 19.690, 30.576, 41.462, 52.348
  Relative phases: phi_i = -360*(d_i/lambda0 + skew_i/lambda_eff)
    ph1 = phi_1 - phi_0, ph2 = phi_2 - phi_0
"""
import sys, os, re, time, base64, socket, struct
import numpy as np

HOST, PORT = "136.71.32.116", 6005
PROMPT = b"diag@chimney-lock:/$ "

COLS = np.array([13.386, 24.271, 35.157])
ROWS = np.array([19.690, 30.576, 41.462, 52.348])
KEYS = [["1", "2", "3"], ["4", "5", "6"], ["7", "8", "9"], ["*", "0", "#"]]
ANTS = np.array([(5, -10), (39, -10), (5, 40)], float)
LAM0 = 299.792458 / 5.24                      # 57.2123 mm (band5g_mhz 5240)
LAM_EFF = LAM0 / np.sqrt(3.42)                # 30.9369 mm (pcb_eps_eff 3.42)
SKEW = np.array([12.0, 21.4, 31.7])           # ch_skew_mm


def predict():
    out = {}
    for r, y in enumerate(ROWS):
        for c, x in enumerate(COLS):
            d = np.hypot(x - ANTS[:, 0], y - ANTS[:, 1])
            phi = -360.0 * (d / LAM0 + SKEW / LAM_EFF)
            p1 = (phi[1] - phi[0] + 180) % 360 - 180
            p2 = (phi[2] - phi[0] + 180) % 360 - 180
            out[KEYS[r][c]] = (p1, p2)
    return out


PRED = predict()


def wrapd(a, b):
    return (a - b + 180) % 360 - 180


def parse_records(data):
    n = len(data) // 24
    arr = np.frombuffer(data[: n * 24], dtype=np.dtype([("ts", "<f4"), ("a", "<u4"), ("b", "<u4"), ("iq", "<6i2")]))
    iq = arr["iq"].astype(float)
    c = np.stack([iq[:, 0] + 1j * iq[:, 1], iq[:, 2] + 1j * iq[:, 3], iq[:, 4] + 1j * iq[:, 5]], 1)
    return c, arr


def avg_traj(chunks, M=300):
    acc = np.zeros(M, complex)
    acc2 = np.zeros(M, complex)
    for ch in chunks:
        n = len(ch)
        if n == 0:
            continue
        z1 = ch[:, 1] * np.conj(ch[:, 0])
        z2 = ch[:, 2] * np.conj(ch[:, 0])
        u1 = z1 / np.abs(z1)
        u2 = z2 / np.abs(z2)
        idx = (np.arange(n) * M / n).astype(int)
        b1 = np.zeros(M, complex)
        b2 = np.zeros(M, complex)
        for k in range(M):
            sel = idx == k
            if sel.any():
                b1[k] = np.mean(u1[sel])
                b2[k] = np.mean(u2[sel])
        for arr in (b1, b2):
            for k in range(1, M):
                if arr[k] == 0:
                    arr[k] = arr[k - 1]
            arr[:] = np.convolve(np.r_[arr[-2:], arr, arr[:2]], np.ones(5) / 5, "valid")
        acc += b1 / np.abs(b1)
        acc2 += b2 / np.abs(b2)
    return acc / len(chunks), acc2 / len(chunks)


def decode_chunks(chunks, verbose=True):
    M = 300
    acc, acc2 = avg_traj(chunks, M)
    p1 = np.degrees(np.angle(acc))
    p2 = np.degrees(np.angle(acc2))
    # smoothed speed -> find dwell grid offset (8 dwells, spacing 39 bins)
    k = np.ones(15) / 15
    z1 = np.convolve(np.r_[acc[-7:], acc, acc[:7]], k, "valid")
    z2 = np.convolve(np.r_[acc2[-7:], acc2, acc2[:7]], k, "valid")
    q1 = np.degrees(np.angle(z1))
    q2 = np.degrees(np.angle(z2))
    sp = np.array([abs(wrapd(q1[i], q1[(i + 1) % M])) + abs(wrapd(q2[i], q2[(i + 1) % M])) for i in range(M)])
    sps = np.convolve(np.r_[sp[-6:], sp, sp[:6]], np.ones(13) / 13, "valid")
    best = None
    for o in np.arange(5.0, 28.0, 0.25):
        tot = 0.0
        for j in range(8):
            tot += sps[int(round(o + 39 * j)) % M]
        if best is None or tot < best[0]:
            best = (tot, o)
    o = best[1]
    digits = []
    info = []
    for j in range(1, 7):
        c = int(round(o + 39 * j)) % M
        idx = [(c + d) % M for d in range(-6, 7)]
        a = np.mean(acc[idx] / np.abs(acc[idx]))
        b = np.mean(acc2[idx] / np.abs(acc2[idx]))
        m1 = float(np.degrees(np.angle(a)))
        m2 = float(np.degrees(np.angle(b)))
        bestd = None
        for ch in "0123456789":
            q1p, q2p = PRED[ch]
            dist = float(np.hypot(wrapd(m1, q1p), wrapd(m2, q2p)))
            if bestd is None or dist < bestd[0]:
                bestd = (dist, ch)
        digits.append(bestd[1])
        info.append((j, c, round(m1, 1), round(m2, 1), bestd[1], round(bestd[0], 1)))
    if verbose:
        print(f"  dwell grid offset={o:.2f}")
        for row in info:
            print(f"  digit{row[0]} @bin{row[1]}: measured=({row[2]:6.1f},{row[3]:6.1f}) -> {row[4]} (dist {row[5]} deg)")
    return "".join(digits), info


def load_captured(dirname):
    prev = 0
    chunks = []
    for i in range(10):
        p = os.path.join(dirname, f"{i:02d}_var__log__vendor__phy_ring0")
        if not os.path.exists(p):
            chunks.append(np.zeros(0, complex))
            continue
        c, _ = parse_records(open(p, "rb").read())
        chunks.append(c[prev:])
        prev = len(c)
    return chunks


# ---------------- live shell helpers ----------------
def recv_prompt(s, timeout=10):
    buf = b""
    end = time.time() + timeout
    while time.time() < end:
        try:
            d = s.recv(65536)
            if not d:
                break
            buf += d
            if buf.endswith(PROMPT):
                break
        except socket.timeout:
            if buf.endswith(PROMPT):
                break
    return buf


def cmd(s, c, timeout=10):
    s.sendall((c + "\n").encode())
    o = recv_prompt(s, timeout).decode("utf-8", "replace")
    if o.startswith(c):
        o = o[len(c):]
    return o.replace("diag@chimney-lock:/$ ", "")


def solve_live():
    s = socket.create_connection((HOST, PORT), timeout=10)
    s.settimeout(0.5)
    banner = recv_prompt(s).decode("utf-8", "replace")
    print(banner[:200].splitlines()[0] if banner else "")
    prev = 0
    chunks = []
    for i in range(10):
        out = cmd(s, "simulate_user", 8)
        b = re.sub(r"[^A-Za-z0-9+/=]", "", cmd(s, "base64 var/log/vendor/phy_ring0", 8))
        data = base64.b64decode(b)
        c, _ = parse_records(data)
        chunks.append(c[prev:])
        prev = len(c)
        print(f"call {i+1}: chunk={len(chunks[-1])} total={len(c)}  {out.strip()[:60]}")
    pin, info = decode_chunks(chunks, verbose=True)
    print("decoded PIN:", pin)
    out = cmd(s, f"unlock {pin}", 10)
    print("UNLOCK RESPONSE:\n" + out)
    s.close()
    return pin, out


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--test":
        for nm in ["callsA", "callsC", "callsD", "callsE", "callsF", "callsG", "calls"]:
            print("==", nm)
            pin, _ = decode_chunks(load_captured(nm), verbose=False)
            print("  PIN:", pin)
    else:
        pin, out = solve_live()
        if "flag{" in out:
            m = re.search(r"flag\{[^}]*\}", out)
            if m:
                open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "flag.txt"), "w").write(m.group(0) + "\n")
                print("FLAG:", m.group(0))
