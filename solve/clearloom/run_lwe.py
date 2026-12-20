#!/usr/bin/env python3
"""Run the C++ BKZ solver on TIO against the saved LWE bundle and print its output."""
import json, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from tio_submit import tio_run


def build_input(bundle, msamp=33, scale=12, M=10, beta=10, delta=0.99):
    lines = ["%d %d %d %d %d %d" % (bundle["n"], msamp, bundle["q"], bundle["e_bound"], M, scale)]
    for i in range(msamp):
        lines.append(" ".join(map(str, bundle["A"][i])))
    lines.append(" ".join(map(str, bundle["b"][:msamp])))
    lines.append("%d %s 45 300000" % (beta, delta))
    return "\n".join(lines) + "\n"


def clean(out):
    tok = out[:16]
    out = out[16:]
    if tok and tok in out:
        out = out.replace(tok, "")
    return out.strip() + "\n"


def main():
    bundle = json.load(open(os.path.join(HERE, "bundle_raw.json")))
    code = open(os.path.join(HERE, "bkz_v2.cpp")).read()
    inp = build_input(bundle)
    open(os.path.join(HERE, "lwe33_33.txt"), "w").write(inp)
    out = tio_run(code, inp)
    cleaned = clean(out)
    open(os.path.join(HERE, "solver_out.txt"), "w").write(cleaned)
    print(cleaned, end="")


if __name__ == "__main__":
    main()
