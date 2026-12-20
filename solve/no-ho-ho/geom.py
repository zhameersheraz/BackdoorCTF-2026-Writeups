#!/usr/bin/env python3
"""Predict relative CSI phases for all 12 keys from the calibration files and match the clusters."""
import numpy as np
from scipy.optimize import linear_sum_assignment

COLS = np.array([180, 360, 540]) * 25.4 / 420 + 2.5      # input_map cols_px + enclosure_map offset
ROWS = np.array([400, 580, 760, 940]) * 25.4 / 420 - 4.5
KEYS = [["1", "2", "3"], ["4", "5", "6"], ["7", "8", "9"], ["*", "0", "#"]]
ANTS = np.array([(5, -10), (39, -10), (5, 40)], float)     # nvram_cal lna0/1/2_pos_um
LAM0 = 299.792458 / 5.24                                   # band5g_mhz 5240
LAM_EFF = LAM0 / np.sqrt(3.42)                             # pcb_eps_eff
SKEW = np.array([12.0, 21.4, 31.7])                        # ch_skew_mm

CLUSTERS = [(-98.3, -85.7), (-162.9, -175.4), (-99.9, -7.5), (-32.4, 169.3), (-50.3, -112.8),
            (-100.0, 34.1), (-150.9, -53.9), (-92.8, -178.7), (-142.3, 44.8), (-62.3, -36.9)]


def wrapd(a, b):
    return (a - b + 180) % 360 - 180


print(f"lambda0 = c/f = 299.792458/5.24 = {LAM0:.4f} mm")
print(f"lambda_eff = lambda0/sqrt(3.42) = {LAM_EFF:.4f} mm")
print("keys (mm): x =", np.round(COLS, 3), " y =", np.round(ROWS, 3))
print("ants (mm):", [(int(a[0]), int(a[1])) for a in ANTS])
print()
print("predicted relative phases phi_i = -360*(d_i/lambda0 + skew_i/lambda_eff):")
P = []
for r, y in enumerate(ROWS):
    for c, x in enumerate(COLS):
        d = np.hypot(x - ANTS[:, 0], y - ANTS[:, 1])
        phi = -360.0 * (d / LAM0 + SKEW / LAM_EFF)
        p1 = (phi[1] - phi[0] + 180) % 360 - 180
        p2 = (phi[2] - phi[0] + 180) % 360 - 180
        P.append((p1, p2))
        print(f"  key {KEYS[r][c]}  d=({d[0]:5.1f},{d[1]:5.1f},{d[2]:5.1f})  pred=({p1:7.1f},{p2:7.1f})")
P = np.array(P)
C = np.array(CLUSTERS)
D = np.hypot(wrapd(C[:, 0:1], P[None, :, 0]), wrapd(C[:, 1:2], P[None, :, 1]))
r, c = linear_sum_assignment(D)
print("\ncluster -> key assignment (Hungarian on circular distance):")
tot = 0.0
for i, j in zip(r, c):
    tot += D[i, j] ** 2
    print(f"  ({C[i,0]:6.1f},{C[i,1]:6.1f}) -> key {KEYS[j//3][j%3]}  pred=({P[j,0]:6.1f},{P[j,1]:6.1f})  err={D[i,j]:4.1f} deg")
print(f"rms residual = {np.sqrt(tot/10):.2f} deg")
print("\nmargins (nearest vs second nearest key per cluster):")
for i in range(10):
    s = np.sort(D[i])
    print(f"  ({C[i,0]:6.1f},{C[i,1]:6.1f})  nearest={s[0]:4.1f}  second={s[1]:4.1f}  margin={s[1]-s[0]:4.1f}")
