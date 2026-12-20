#!/usr/bin/env python3
"""ChainVote (BackdoorCTF 2026) solver.

Two flaws chained:
  1) The registrar RSA exponent d only depends on nextprime(g) for the small set of
     "digit-sum power" numbers g = (digitsum(g)+k)^k, so d can be enumerated and
     matched against the deterministic nonce r = H(d, user.x, height) in block 0.
     Knowing d leaks alice/bob/carol's private keys from their proposal-1 signatures.
  2) Guardian checkpoint nonces are biased to 250 bits (6 bits short). 80 signatures
     give a hidden-number-problem lattice whose short vector reveals the guardian key.
     Then forge the release signature for the public order and collect the flag.
"""
import sys, os, time, json, re, pickle, random, hashlib, socket, math
import numpy as np

try:
    import gmpy2
    def is_prime(n): return gmpy2.is_prime(n)
except Exception:
    from sympy import isprime
    def is_prime(n): return isprime(n)

HOST, PORT = "136.71.32.116", 6003
M = 80  # number of checkpoints used in the HNP lattice

# ---------------------------------------------------------------- secp256k1
P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
B = 1 << 250
Bc = B // 2

def add(a, b):
    if a is None: return b
    if b is None: return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0: return None
    if a == b:
        m = 3 * a[0] * a[0] * pow(2 * a[1], -1, P) % P
    else:
        m = (b[1] - a[1]) * pow(b[0] - a[0], -1, P) % P
    x = (m * m - a[0] - b[0]) % P
    return x, (m * (a[0] - x) - a[1]) % P

def mul(k, pt):
    acc = None
    while k:
        if k & 1: acc = add(acc, pt)
        pt = add(pt, pt)
        k >>= 1
    return acc

def H(*parts):
    data = "|".join(map(str, parts)).encode()
    return int.from_bytes(hashlib.sha256(data).digest(), "big") % N

# fast fixed-base multiplication (8-bit windows, Jacobian coordinates)
def jac_double(Pt):
    X, Y, Z = Pt
    if Z == 0 or Y == 0: return (0, 1, 0)
    YY = Y*Y % P
    S = 4*X*YY % P
    M3 = 3*X*X % P
    X3 = (M3*M3 - 2*S) % P
    Y3 = (M3*(S - X3) - 8*YY*YY) % P
    Z3 = 2*Y*Z % P
    return (X3, Y3, Z3)

def jac_add_affine(Pt, Q):
    X1, Y1, Z1 = Pt
    if Z1 == 0: return (Q[0], Q[1], 1)
    x2, y2 = Q
    Z1Z1 = Z1*Z1 % P
    U2 = x2*Z1Z1 % P
    S2 = y2*Z1 % P * Z1Z1 % P
    Hh = (U2 - X1) % P
    Rr = (S2 - Y1) % P
    if Hh == 0:
        if Rr == 0: return jac_double(Pt)
        return (0, 1, 0)
    HH = Hh*Hh % P
    HHH = Hh*HH % P
    V = X1*HH % P
    X3 = (Rr*Rr - HHH - 2*V) % P
    Y3 = (Rr*(V - X3) - Y1*HHH) % P
    Z3 = Z1*Hh % P
    return (X3, Y3, Z3)

def build_table(w=8):
    nw = (256 + w - 1)//w
    base = G
    table = []
    for _ in range(nw):
        row = [None]*(1 << w)
        cur = base
        row[1] = cur
        for v in range(2, 1 << w):
            x1, y1 = cur; x2, y2 = base
            if x1 == x2:
                if (y1 + y2) % P == 0:
                    cur = None
                else:
                    m = 3*x1*x1 % P * pow(2*y1 % P, -1, P) % P
                    x3 = (m*m - 2*x1) % P
                    cur = (x3, (m*(x1-x3)-y1) % P)
            else:
                m = (y2-y1) % P * pow((x2-x1) % P, -1, P) % P
                x3 = (m*m - x1 - x2) % P
                cur = (x3, (m*(x1-x3)-y1) % P)
            row[v] = cur
        table.append(row)
        b = base
        for _ in range(w):
            if b is None: break
            x1, y1 = b
            m = 3*x1*x1 % P * pow(2*y1 % P, -1, P) % P
            x3 = (m*m - 2*x1) % P
            b = (x3, (m*(x1-x3)-y1) % P)
        base = b
    return table

_TABLE = None
def get_table():
    global _TABLE
    if _TABLE is None:
        _TABLE = build_table(8)
    return _TABLE

def mul_jac(k, table):
    acc = (0, 1, 0)
    j = 0
    while k:
        b = k & 255
        if b: acc = jac_add_affine(acc, table[j][b])
        k >>= 8
        j += 1
    return acc

def jac_eq_affine(Pt, Q):
    X, Y, Z = Pt
    if Z == 0: return False
    Z2 = Z*Z % P
    if X != Q[0]*Z2 % P: return False
    return Y == Q[1]*Z2 % P*Z % P

def jac_to_affine(Pt):
    X, Y, Z = Pt
    if Z == 0: return None
    zi = pow(Z, -1, P)
    zi2 = zi*zi % P
    return (X*zi2 % P, Y*zi2 % P*zi % P)

# ---------------------------------------------------------------- service client
PROMPT = b"[users|ledger|vote|checkpoint|release|quit]> "

class Client:
    def __init__(self, host=HOST, port=PORT, timeout=60):
        self.s = socket.create_connection((host, port), timeout=timeout)
        self.s.settimeout(timeout)
        self.buf = b""
        self.banner = self._read_until(PROMPT).decode(errors="replace")
    def _read_until(self, marker):
        while marker not in self.buf:
            chunk = self.s.recv(65536)
            if not chunk: break
            self.buf += chunk
        idx = self.buf.find(marker)
        if idx == -1:
            out, self.buf = self.buf, b""
            return out
        end = idx + len(marker)
        out, self.buf = self.buf[:end], self.buf[end:]
        return out
    def cmd(self, line):
        self.s.sendall(line.encode() + b"\n")
        return self._read_until(PROMPT).decode(errors="replace")
    def close(self):
        try: self.s.close()
        except Exception: pass

def extract_json(text):
    dec = json.JSONDecoder()
    for i, ch in enumerate(text):
        if ch in "[{":
            try:
                obj, _ = dec.raw_decode(text, i)
                return obj
            except Exception:
                continue
    return None

# ---------------------------------------------------------------- LLL / HNP
def gs_from_basis(basis):
    n = len(basis); d = len(basis[0])
    mx = max(abs(v).bit_length() for row in basis for v in row)
    scale = math.ldexp(1.0, -(mx - 20))
    A = np.empty((d, n), dtype=np.float64)
    for i, row in enumerate(basis):
        A[:, i] = [float(v)*scale for v in row]
    Q, R = np.linalg.qr(A, mode='reduced')
    mu = np.zeros((n, n))
    Bn = np.zeros(n)
    for i in range(n):
        for j in range(i):
            mu[i, j] = R[j, i] / R[j, j]
        Bn[i] = R[i, i]*R[i, i]
    return mu, Bn

def lll(basis, delta=0.99, recompute_every=300, verbose=False):
    b = [list(row) for row in basis]
    n = len(b); d = len(b[0])
    mu, Bn = gs_from_basis(b)
    k = 1; swaps = 0; steps = 0
    t0 = time.time()
    while k < n:
        steps += 1
        for j in range(k-1, -1, -1):
            q = int(round(mu[k, j]))
            if q != 0:
                bk = b[k]; bj = b[j]
                b[k] = [x - q*y for x, y in zip(bk, bj)]
                if j > 0:
                    mu[k, :j] -= q*mu[j, :j]
                mu[k, j] -= q
        if Bn[k] >= (delta - mu[k, k-1]*mu[k, k-1]) * Bn[k-1]:
            k += 1
        else:
            b[k], b[k-1] = b[k-1], b[k]
            m_old = mu[k, k-1]
            B_new = Bn[k] + m_old*m_old*Bn[k-1]
            if B_new <= 0 or not math.isfinite(B_new):
                mu, Bn = gs_from_basis(b); k = max(k-1, 1); continue
            mu_new = m_old * Bn[k-1] / B_new
            Bn[k] = Bn[k-1] * Bn[k] / B_new
            Bn[k-1] = B_new
            mu[k, k-1] = mu_new
            if k-1 > 0:
                tmp = mu[k, :k-1].copy()
                mu[k, :k-1] = mu[k-1, :k-1]
                mu[k-1, :k-1] = tmp
            if k+1 < n:
                t = mu[k+1:, k].copy()
                mu[k+1:, k] = mu[k+1:, k-1] - m_old*t
                mu[k+1:, k-1] = t + mu_new*mu[k+1:, k]
            swaps += 1
            if swaps % recompute_every == 0:
                mu, Bn = gs_from_basis(b)
            k = max(k-1, 1)
    if verbose:
        print(f"  lll steps={steps} swaps={swaps} time={time.time()-t0:.1f}s", flush=True)
    return b

def solve_hnp(sigs, cm=0.3, delta=0.99, verbose=True):
    m = len(sigs)
    C = int(B * N * math.sqrt(m+2) * cm)
    d = m + 2
    Mx = [[0]*d for _ in range(d)]
    for i in range(m):
        Mx[i][i] = N*N
    for i in range(m):
        Mx[m][i] = sigs[i][0]*N
    Mx[m][m] = B
    for i in range(m):
        Mx[m+1][i] = ((sigs[i][1] - Bc) % N) * N
    Mx[m+1][m+1] = C
    R = lll(Mx, delta=delta, verbose=verbose)
    for row in R:
        if abs(row[m+1]) == C:
            xx = row[m] // B
            if row[m+1] > 0: xx = -xx
            xx %= N
            if all(((sigs[i][1] - sigs[i][0]*xx) % N) < B for i in range(m)):
                return xx
    return None

# ---------------------------------------------------------------- registrar d candidates
E = 65537
KMAX = 300

def upper_b(k):
    b = k + 10
    for _ in range(30):
        nb = 9*(int(k*math.log10(max(b, 2)))+1) + k
        if nb <= b: return b + 5
        b = nb
    return b + 5

def next_prime(n):
    if n < 2: return 2
    p = int(n) + 1
    if p <= 2: return 2
    if p % 2 == 0: p += 1
    while not is_prime(p):
        p += 2
    return p

def _np_worker(g):
    return (g, next_prime(g))

def build_candidates(cache="cand_d_all.pkl", verbose=True):
    if os.path.exists(cache):
        return pickle.load(open(cache, "rb"))
    t0 = time.time()
    sols = []
    for k in range(2, KMAX+1):
        hi = upper_b(k)
        for b in range(k+1, hi+1):
            if (b - k) % 9 != pow(b, k, 9) % 9:
                continue
            g = pow(b, k)
            if sum(map(int, str(g))) + k == b:
                sols.append((g, b, k))
    gs = sorted(set(g for g, _, _ in sols))
    if verbose:
        print(f"[*] enumerated {len(gs)} valid g=(digitsum(g)+k)^k values up to k={KMAX} in {time.time()-t0:.1f}s", flush=True)
    t0 = time.time()
    try:
        from multiprocessing import Pool
        with Pool(min(8, os.cpu_count() or 1)) as pool:
            pairs = pool.map(_np_worker, gs)
    except Exception:
        pairs = [(g, next_prime(g)) for g in gs]
    plist = sorted(set(p for _, p in pairs))
    if verbose:
        print(f"[*] nextprime on all g -> {len(plist)} unique primes in {time.time()-t0:.1f}s", flush=True)
    t0 = time.time()
    cands = []
    for i in range(len(plist)):
        for j in range(i+1, len(plist)):
            p, q = plist[i], plist[j]
            if p == q: continue
            phi = (p-1)*(q-1)
            if math.gcd(E, phi) == 1:
                cands.append((max(p.bit_length(), q.bit_length()), pow(E, -1, phi)))
    cands.sort()
    if verbose:
        print(f"[*] built {len(cands)} candidate d values in {time.time()-t0:.1f}s", flush=True)
    pickle.dump(cands, open(cache, "wb"))
    return cands

# ---------------------------------------------------------------- solve
def vote_yes(c, name, sk):
    c.s.sendall(b"vote\n")
    c._read_until(b"name: ")
    c.s.sendall(name.encode() + b"\n")
    c._read_until(b"Enter your key: ")
    c.s.sendall(str(sk).encode() + b"\n")
    c._read_until(b"yes/no: ")
    c.s.sendall(b"yes\n")
    resp = c._read_until(PROMPT).decode(errors="replace")
    return "ballot mined" in resp

def attempt(tbl, cands):
    c = Client(HOST, PORT, timeout=60)
    banner = c.banner
    m_pk = re.search(r"guardian pk = \((\d+), (\d+)\)", banner)
    pk = (int(m_pk.group(1)), int(m_pk.group(2)))
    order = re.search(r"release order = ([0-9a-f]+)", banner).group(1)

    users = extract_json(c.cmd("users"))
    ledger = extract_json(c.cmd("ledger"))
    alice_x = users["alice"]["pk"][0]
    R_alice = tuple(ledger[0]["R"])

    # stage 1: recover registrar d and the three voters' private keys
    t0 = time.time()
    d = None
    for idx, (bits, cand) in enumerate(cands):
        r = H(cand, alice_x, 0)
        if jac_eq_affine(mul_jac(r, tbl), R_alice):
            d = cand
            print(f"[1] registrar d recovered: candidate #{idx}/{len(cands)}, max prime ~{bits} bits, {time.time()-t0:.2f}s", flush=True)
            break
    if d is None:
        print("[-] no matching d candidate", flush=True)
        c.close(); return None

    keys = {}
    for name, height in [("alice", 0), ("bob", 1), ("carol", 2)]:
        u = users[name]; blk = ledger[height]
        upk = tuple(u["pk"])
        e = H(tuple(blk["R"]), upk, 1, tuple(blk["ballot"]))
        r = H(d, upk[0], height)
        sk = (blk["s"] - r) * pow(e, -1, N) % N
        assert jac_eq_affine(mul_jac(sk, tbl), upk)
        keys[name] = sk
        print(f"[1] {name} sk = {str(sk)[:24]}... (pk check ok)", flush=True)

    for name in ("alice", "bob", "carol"):
        ok = vote_yes(c, name, keys[name])
        print(f"[1] vote yes as {name:5s} -> {'ballot mined' if ok else 'FAILED'}", flush=True)
        if not ok:
            c.close(); return None
    ledger2 = extract_json(c.cmd("ledger"))
    counted = {b["voter"] for b in ledger2 if b["proposal"] == 2 and tuple(b["ballot"]) != (0, 0)}
    tally = sum(users[n]["stake"] for n in counted)
    print(f"[1] proposal 2 tally = {tally}/50 (voters: {','.join(sorted(counted))})", flush=True)
    if tally < 50:
        c.close(); return None

    # stage 2: biased-nonce checkpoints -> HNP
    t0 = time.time()
    c.s.sendall(b"checkpoint\n" * M)
    sigs = []
    for i in range(M):
        resp = c._read_until(PROMPT).decode(errors="replace")
        obj = extract_json(resp)
        if obj is None:
            print("[-] bad checkpoint response", flush=True)
            c.close(); return None
        R = tuple(obj["R"]); head = obj["head"]; s = obj["s"]
        e = H("checkpoint", R, pk, head)
        sigs.append((e, s))
    print(f"[2] collected {M} guardian checkpoints in {time.time()-t0:.1f}s (nonces < 2^250)", flush=True)
    t0 = time.time()
    x = solve_hnp(sigs, cm=0.3, delta=0.99, verbose=True)
    if x is None:
        print("[-] HNP lattice failed on this instance", flush=True)
        c.close(); return None
    assert jac_eq_affine(mul_jac(x, tbl), pk)
    print(f"[2] guardian x = {str(x)[:24]}... recovered in {time.time()-t0:.1f}s (xG == pk)", flush=True)

    # stage 3: forge release signature for the public order
    k = random.randrange(1, N)
    R = jac_to_affine(mul_jac(k, tbl))
    e = H("release", R, pk, order)
    s = (k + e * x) % N
    assert jac_to_affine(mul_jac(s, tbl)) == add(R, mul(e, pk))
    print(f"[3] forged release sig: R.x={str(R[0])[:20]}... s={str(s)[:20]}...", flush=True)

    c.s.sendall(b"release\n")
    c._read_until(b"R.x: ")
    c.s.sendall(str(R[0]).encode() + b"\n")
    c._read_until(b"R.y: ")
    c.s.sendall(str(R[1]).encode() + b"\n")
    c._read_until(b"s: ")
    c.s.sendall(str(s).encode() + b"\n")
    resp = c._read_until(PROMPT).decode(errors="replace")
    mflag = re.search(r"flag\{[^}]+\}", resp)
    print(f"[3] release -> {mflag.group(0) if mflag else resp.strip()[:120]}", flush=True)
    c.close()
    return mflag.group(0) if mflag else None

def main():
    cands = build_candidates()
    print(f"[*] loaded {len(cands)} candidate d values", flush=True)
    tbl = get_table()
    for attempt_no in range(1, 6):
        print(f"=== attempt {attempt_no} ===", flush=True)
        try:
            flag = attempt(tbl, cands)
        except Exception as ex:
            print(f"[-] attempt crashed: {ex!r}", flush=True)
            flag = None
        if flag:
            print("FLAG: " + flag, flush=True)
            open("flag.txt", "w").write(flag + "\n")
            return
    print("[-] all attempts failed", flush=True)
    sys.exit(1)

if __name__ == "__main__":
    main()
