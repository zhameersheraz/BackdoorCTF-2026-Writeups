#!/usr/bin/env python3
"""Domino trail enumeration + bonus model for the Fun n Games inner game.

Hands (L, R, 6 tiles) are the ones the outer deals for the fixed Mastermind
answer 5245 (see get_hands.py).  Score starts at L+R, resets on every deal,
and every placed tile (d1,d2) adds d1+d2 (outer CALL_1C).  A bonus is
available on a move iff score > 4 and score % 5 == 0, and is banked when the
player calls score // 5 (outer CALL_1D).
"""
import collections

HANDS = [
    (5, 1, [(0, 2), (0, 5), (0, 3), (6, 6), (2, 6), (0, 1)]),
    (2, 1, [(1, 3), (2, 4), (1, 5), (0, 0), (0, 4), (3, 5)]),
    (3, 0, [(0, 2), (3, 6), (1, 6), (1, 2), (1, 4), (1, 1)]),
]


def trails(L, R, tiles):
    """All valid orders/ends to place every tile of a hand."""
    res = []

    def rec(l, r, rem, seq):
        if rem == 0:
            res.append(list(seq))
            return
        for i, (a, b) in enumerate(tiles):
            if not (rem >> i & 1):
                continue
            if a == l:
                rec(b, r, rem & ~(1 << i), seq + [('l', a, b)])
            if b == l and a != b:
                rec(a, r, rem & ~(1 << i), seq + [('l', b, a)])
            if a == r:
                rec(l, b, rem & ~(1 << i), seq + [('r', a, b)])
            if b == r and a != b:
                rec(l, a, rem & ~(1 << i), seq + [('r', b, a)])

    rec(L, R, (1 << len(tiles)) - 1, [])
    return res


def bonus_positions(L, R, tr):
    score = L + R
    pos = []
    for i, (end, d1, d2) in enumerate(tr):
        score += d1 + d2
        if score > 4 and score % 5 == 0:
            pos.append((i, score, score // 5))
    return pos


def report():
    per_hand = []
    for hi, (L, R, tiles) in enumerate(HANDS):
        trs = trails(L, R, tiles)
        dist = collections.Counter(len(bonus_positions(L, R, t)) for t in trs)
        print("HAND %d: %d trails, bonuses per trail: %s" % (
            hi + 1, len(trs), sorted(dist.items())))
        per_hand.append(trs)
    comb = collections.Counter()
    for t1 in per_hand[0]:
        b1 = len(bonus_positions(*HANDS[0][:2], t1))
        for t2 in per_hand[1]:
            b2 = len(bonus_positions(*HANDS[1][:2], t2))
            for t3 in per_hand[2]:
                b3 = len(bonus_positions(*HANDS[2][:2], t3))
                comb[b1 + b2 + b3] += 1
    print("TOTAL: %d trail combinations, bonus-count distribution: %s" % (
        sum(comb.values()), sorted(comb.items())))
    return comb


if __name__ == '__main__':
    report()
