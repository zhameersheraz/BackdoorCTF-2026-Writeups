#!/usr/bin/env python3
"""Fun n Games (BackdoorCTF 2026, Rev) solver.

The outer ELF decrypts an inner ELF into a memfd and ptrace-drives it.
The inner game is Mastermind (5245) followed by three hands of 6 dominoes.
Each move is validated by the outer through an HMAC token chain; the inner
runs a small VM over the move (d1, d2, call, end) and asks the outer for
CALL_1C (place tile, score += d1 + d2) and CALL_1D (bonus).

Bonus rule (outer CALL_1D): after a successful placement, if score > 4 and
score % 5 == 0 the player may call score // 5 to bank a bonus. D+0x11c counts
bonuses and is never reset, and the final outer opcode 5 uses tag 0x0a iff
that count is exactly 9.  Across all valid domino trails (30 * 40 * 70 =
84,000) exactly ONE trail combination reaches 9 bonuses, so it is forced.
Calls on the other 9 moves do not earn anything; 0 is used there.

With all 18 placements valid the inner reaches its final stage, asks the outer
for the opcode 5 token (tag 0x0a, 9 bonuses), decrypts the 0x32-byte flag from
the mock channel reply and checks SHA-256(flag)[:8] == 0e2209cebc11b857.
"""
import sys, time

from bonus_stats import HANDS, trails, bonus_positions


def find_unique_trail():
    per_hand = []
    for (L, R, tiles) in HANDS:
        good = []
        for tr in trails(L, R, tiles):
            bp = bonus_positions(L, R, tr)
            if len(bp) == 3:
                good.append((tr, bp))
        per_hand.append(good)
    combos = [(a, b, c) for a in per_hand[0] for b in per_hand[1] for c in per_hand[2]]
    assert len(combos) == 1, "expected exactly one 9-bonus trail combo, got %d" % len(combos)
    return combos[0]


def build_moves(combo):
    moves = []
    for (tr, bp) in combo:
        calls = {i: b for (i, sc, b) in bp}
        for i, (end, d1, d2) in enumerate(tr):
            moves.append((end, d1, d2, calls.get(i, 0)))
    return moves


def main():
    combo = find_unique_trail()
    moves = build_moves(combo)
    print("unique 9-bonus trail:")
    for i, (end, d1, d2, call) in enumerate(moves):
        print("  move %2d: end=%s tile=%d%d call=%d%s" % (
            i + 1, end, d1, d2, call, "  <-- bonus" if call else ""))

    import os
    import emu
    path = 'challenge'
    if not os.path.exists(path):
        for cand in ('../../work/fun-n-games/challenge', '../challenge', 'challenge (1)'):
            if os.path.exists(cand):
                path = cand
                break
    outer = open(path, 'rb').read()
    e = emu.Emu(outer, b'', trace=False)
    p = e.outer
    inputs = [b'5245\n']
    for (end, d1, d2, call) in moves:
        inputs.append((end + '\n').encode())
        inputs.append(('%d%d\n' % (d1, d2)).encode())
        inputs.append(('%d\n' % call).encode())

    out_pos = 0
    err_pos = 0
    flag = None
    for inp in inputs:
        e.stdin.append(inp)
        res = e.run(p, deadline=time.time() + 300)
        out = bytes(e.out.buf[out_pos:])
        err = bytes(e.err.buf[err_pos:])
        out_pos = len(e.out.buf)
        err_pos = len(e.err.buf)
        if out:
            txt = out.decode('latin1')
            print(txt.rstrip())
            for line in txt.splitlines():
                if line.startswith('flag{'):
                    flag = line.strip()
        if res[0] in ('exit', 'error'):
            break
    print("final state:", res)
    if flag:
        print("FLAG:", flag)
    else:
        print("no flag found")
        sys.exit(1)


if __name__ == '__main__':
    main()
