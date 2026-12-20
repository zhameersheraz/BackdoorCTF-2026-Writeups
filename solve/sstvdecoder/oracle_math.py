#!/usr/bin/env python3
"""Oracle design: tune window samples so bit = [X > T] for arbitrary int16 X.
Closed-form Goertzel + exact verification with heapsim's goertzel."""
import math, struct, random

WSB = {0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x20}

def allowed_val(v):
    lo = v & 0xff; hi = (v >> 8) & 0xff
    return lo not in WSB and hi not in WSB

def sample_from_bytes(b0, b1):
    return b0 | (b1 << 8)

def omega(rate, w, f):
    return 2.0 * math.pi * f / rate + math.pi / w

def coeffs(rate, w, k, fixed):
    """fixed: list of (pos, value) for known samples (pos != k).
    Returns (a0,a1,b0,b1) for a tuning sample at pos m (passed separately)."""
    raise NotImplementedError

def ab_with(rate, w, k, samples):
    """samples: dict pos->value for all pos except k. Returns (a,b) with v[k]=X."""
    A = {}
    for f in (1100.0, 1300.0):
        om = omega(rate, w, f)
        ar = ai = 0.0
        for n, val in samples.items():
            if n == k: continue
            ar += val * math.cos(-n * om)
            ai += val * math.sin(-n * om)
        A[f] = (ar, ai, om)
    P = {}
    for f in (1100.0, 1300.0):
        ar, ai, om = A[f]
        P[f] = ar * math.cos(k * om) - ai * math.sin(k * om)
    a = 2.0 * (P[1100.0] - P[1300.0])
    b = (A[1100.0][0] ** 2 + A[1100.0][1] ** 2) - (A[1300.0][0] ** 2 + A[1300.0][1] ** 2)
    return a, b

def ab_linear(rate, w, k, m, fixed):
    """fixed: dict pos->val (excluding k and m). Return (a0,a1,b0,b1): a=a0+a1*v_m, b=b0+b1*v_m."""
    C = {}
    for f in (1100.0, 1300.0):
        om = omega(rate, w, f)
        cr = ci = 0.0
        for n, val in fixed.items():
            if n == k or n == m: continue
            cr += val * math.cos(-n * om)
            ci += val * math.sin(-n * om)
        C[f] = (cr, ci, om)
    # P_f(v) = Re((C_f + v e^{-i m om}) e^{i k om}) = P0_f + v cos((k-m) om)
    P0 = {}
    for f in (1100.0, 1300.0):
        cr, ci, om = C[f]
        P0[f] = cr * math.cos(k * om) - ci * math.sin(k * om)
    a0 = 2.0 * (P0[1100.0] - P0[1300.0])
    a1 = 2.0 * (math.cos((k - m) * C[1100.0][2]) - math.cos((k - m) * C[1300.0][2]))
    # b(v) = |C+v e^{-i m om}|^2 diff = b0 + 2v(Re(C1100 e^{i m om1100}) - Re(C1300 e^{i m om1300}))
    b0 = (C[1100.0][0] ** 2 + C[1100.0][1] ** 2) - (C[1300.0][0] ** 2 + C[1300.0][1] ** 2)
    b1 = 0.0
    for f, sgn in ((1100.0, 1.0), (1300.0, -1.0)):
        cr, ci, om = C[f]
        b1 += 2.0 * sgn * (cr * math.cos(m * om) - ci * math.sin(m * om))
    return a0, a1, b0, b1

def solve_tune(a0, a1, b0, b1, T):
    """Return integer v in [-32768,32767] s.t. a>0, a*T+b<=0, a*(T+1)+b>0 (strict), else None."""
    # linear inequalities: c0 + c1*v <= 0 or > 0
    lo, hi = -32768, 32767
    # helper to apply c0 + c1*v <= 0
    def le(c0, c1):
        nonlocal lo, hi
        if c1 == 0:
            return c0 <= 0
        r = -c0 / c1
        if c1 > 0:
            hi = min(hi, math.floor(r))
        else:
            lo = max(lo, math.ceil(r))
        return lo <= hi
    # a > 0  <=>  -a < 0 <=> -(a0+a1 v) <= -eps ... handle strictly: a0+a1 v >= 1e-9
    # use integer-safe approach: a>0 strict
    def lt_zero(c0, c1):
        # c0 + c1 v < 0
        nonlocal lo, hi
        if c1 == 0:
            return c0 < 0
        r = -c0 / c1
        if c1 > 0:
            hi = min(hi, math.ceil(r) - 1)
        else:
            lo = max(lo, math.floor(r) + 1)
        return lo <= hi
    if not lt_zero(-a0, -a1): return None       # a > 0
    if not le(a0 * T + b0, a1 * T + b1): return None
    if not lt_zero(-(a0 * (T + 1) + b0), -(a1 * (T + 1) + b1)): return None
    if lo > hi: return None
    return (lo, hi)

def find_tune(rate, w, k, fixed, m, T, allowed=allowed_val):
    """fixed: dict pos->val (all known positions except k and m). Return v_m or None."""
    a0, a1, b0, b1 = ab_linear(rate, w, k, m, fixed)
    rng = solve_tune(a0, a1, b0, b1, T)
    if rng is None: return None
    lo, hi = rng
    lo = max(lo, -32768); hi = min(hi, 32767)
    for v in range(lo, hi + 1):
        if allowed(v):
            return v
    return None
