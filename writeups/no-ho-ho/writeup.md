# NO HO HO - BackdoorCTF 2026

| Player | Team | Division | Category |
|---|---|---|---|
| zham | 0xZen | Open | Misc |

**Flag:** `flag{h0_h0_h0_y0u_g0_t0_n1c3_l157_f0r_n3x7_t3n_y34rs}`

---

## 1. What we got

> It's Christmas Eve, and Santa is stuck on the roof! This chimney's smart lock is engaged with a 3-attempt lockout. Connect to the terminal, inspect the system files, figure out the 6-digit access PIN, and unlock the chimney so Christmas can go on.

Misc, 466 points, 134 solves, author `lime_for_snake`. Endpoint: `nc 136.71.32.116 6005`.

Connecting drops into a fake diagnostic shell `diag@chimney-lock:/$` with a read-only tree: `ls, cd, pwd, cat, head, tail, stat, xxd, base64, clear, exit`, plus `simulate_user` ("Run user keypad interaction") and `unlock <PIN>`. Three attempts, and the config says a lockout rotates the session PIN and resets the filesystem.

![recon](assets/01-recon.png)

---

## 2. The system files

The filesystem is a synthetic device tree for "NO HO HO OS 2.4.12-eve". The interesting files are the hardware calibration tables:

| File | Contents |
|---|---|
| `/etc/chimneylock` | pin_length 6, max_failed_attempts 3, lockout_action rotate_session_pin_and_reset_fs |
| `/etc/security/se_policy` | pin_digits 6, max_attempts 3, on_lockout zeroize_session_and_rotate_pin, touch_coord_masking true |
| `/lib/firmware/brcm/nvram_cal` | BCM43455: rxchain 7 (3 RX), txchain 1, band5g_mhz 5240, lna0/1/2_pos_um = (5000,-10000), (39000,-10000), (5000,40000), pa_pos_um (22000,-15000) |
| `/etc/board/rev2_cal` | pcb_eps_eff 3.42, ch_skew_mm 12.0,21.4,31.7, lna_gain_db 14.5,14.5,14.5 |
| `/etc/board/enclosure_map` | panel_origin_offset_mm 2.5,-4.5, cover_glass_thickness_mm 1.10 |
| `/system/ui/input_map` | lcd_density_dpi 420, cols_px [180,360,540], rows_px [400,580,760,940], keys 1-9,*0# |
| `/lib/firmware/brcm/fw_manifest` | capture_cap 10 |

![calib](assets/02-calib.png)

Two things stand out: the 420 dpi key grid, the panel offset and the three LNA positions at 5240 MHz are exactly the inputs of a 3-antenna phase (CSI) model, and `capture_cap: 10` tells us `simulate_user` gives 10 captures per connection.

---

## 3. The escrow PIN is a decoy

`/var/log/security/se_escrow` is a scrypt envelope (n=8192, r=8, p=1) and `/etc/security/se_escrow_backup` is the matching decryptor: scrypt(pin) splits into enc_key and mac_key, HMAC-SHA256 checks nonce+ct, then a SHA-256 counter keystream decrypts the JSON. A 6-digit PIN is 1,000,000 candidates, so it can be checked offline. A small OpenCL brute forcer found `891225` in a few minutes:

```
{'device': 'chimney-lock-01', 'escrow_pin': '891225', 'status': 'VALID'}
```

Sending `unlock 891225` on a fresh connection is rejected ("oh you are going to naughty list", latch_audit records UNLOCK_DENIED attempts=1). The escrow PIN is an offline recovery value, not the live session PIN: with `rotate_session_pin_and_reset_fs`, every connection gets a fresh random 6-digit PIN, so the escrow value only burns one of the three attempts.

![escrow](assets/03-escrow.png)

---

## 4. simulate_user and phy_ring0

`simulate_user` appends to logs in `/var/log`, `/var/spool/mqtt` and `/proc/interrupts`. Most are fixed decoys, identical in every session: `opt_amb` (prox/lux lines), `mems_fifo` (ICM-42688 accel records), `rail_samp0` (a smooth ramp), `flue_therm`, `apdu_spool` (6 AES-GCM frames per call, key not on disk), `pub_queue` (JSON with a digest), interrupts.

The only PIN-dependent file is `/var/log/vendor/phy_ring0`: 24-byte records made of a float32 timestamp, u32 `0x62a0b`, a u32 noise field (`0x35bd6` plus small jitter) and three complex int16 (I/Q per RX chain). One call appends ~590-660 records and the file is cumulative. The timestamp step doubles on every call and the gap between calls grows exponentially, but in normalized time every call replays the same waveform: home, six keypad dwells, home.

![logs](assets/04-logs.png)

---

## 5. Ten fingerprints

With `z1 = c1*conj(c0)` and `z2 = c2*conj(c0)` the random common phase per record cancels. Averaging unit phasors over the 10 calls on 300 normalized bins gives a clean trajectory (|R| around 0.99) with 8 plateaus: home, 6 digit dwells, home. Single calls are noisy and the transition timing jitters a little, so the coherence |R| dips between dwells and stays near 1.0 on the plateaus.

![trajectory](assets/09-trajectory.png)

The dwells sit on a grid at bin `15 + 39*j` (offset 16.5 after aligning the smoothed speed minima). Taking the mean unit phasor in a +-6 bin window around each digit dwell over 7 captured sessions gives 42 points that collapse into 10 clusters (circular distance under 22 deg). Each cluster is one key; colors are sessions and stars are the cluster centers.

![clusters](assets/10-clusters.png)

The numbers behind the clusters:

```
K0: ( -98.3,  -85.7) n=7     K5: (-100.0,   34.1) n=4
K1: (-162.9, -175.4) n=7     K6: (-150.9,  -53.9) n=4
K2: ( -99.9,   -7.5) n=6     K7: ( -92.8, -178.7) n=2
K3: ( -32.4,  169.3) n=5     K8: (-142.3,   44.8) n=2
K4: ( -50.3, -112.8) n=4     K9: ( -62.3,  -36.9) n=1
```

All ten digits appear; `*` and `#` never do. The middle `ph1` group has 4 clusters (a full column of 4 rows), the other two have 3 each, which already lines up with the 3x4 keypad: middle column = 2,5,8,0, left = 1,4,7, right = 3,6,9.

![dwells](assets/05-dwells.png)

---

## 6. Geometry from the calibration files

The relative phases are the difference of the phases seen by each RX chain for a finger at key position `P`:

```
phi_i(P) = -360 * (d_i / lambda0 + skew_i / lambda_eff)
lambda0   = 299.792458 / 5.24                  = 57.2123 mm   (band5g_mhz 5240)
lambda_eff = lambda0 / sqrt(pcb_eps_eff)       = 30.9369 mm   (pcb_eps_eff 3.42)
d_i        = hypot(P - lna_i)                                  (nvram_cal lna positions)
skew       = 12.0, 21.4, 31.7 mm                               (ch_skew_mm)
ph1 = phi_1 - phi_0,  ph2 = phi_2 - phi_0
```

Key positions come from `input_map` and `enclosure_map` (420 dpi, 25.4/420 mm per px, plus the panel origin offset):

```
x = cols_px * 25.4/420 + 2.5 = 13.386, 24.271, 35.157 mm
y = rows_px * 25.4/420 - 4.5 = 19.690, 30.576, 41.462, 52.348 mm
```

Left panel: the 3x4 key grid and the three RX LNAs on the board in mm, dashed lines are the distances d_i from key 5. Right panel: the relative phases those positions predict for all 12 keys.

![setup](assets/08-setup.png)

The air path uses the free-space wavelength and the PCB feed skew is converted with the effective wavelength; both the sign (negative) and that split came out of the fit. With zero free parameters the 12 keys predict:

```
key 1: (-162.0,-173.4)   key 2: ( -95.2, 177.3)   key 3: ( -31.5, 168.3)
key 4: (-150.6, -47.9)   key 5: ( -98.4, -81.6)   key 6: ( -47.7,-109.9)
key 7: (-143.0,  45.3)   key 8: (-100.4,  -5.1)   key 9: ( -58.8, -43.9)
key *: (-137.7,  72.7)   key 0: (-101.9,  37.4)   key #: ( -66.6,   1.5)
```

Matching the 10 clusters to the 12 predicted keys (Hungarian on circular distance) gives a unique one-to-one assignment: errors 0.9 to 7.8 deg, rms 4.23 deg, and every cluster has a 27+ deg margin to its second-nearest key.

| Cluster | Key | Predicted | Error |
|---|---|---|---|
| (-98.3, -85.7) | 5 | (-98.4, -81.6) | 4.1 |
| (-162.9, -175.4) | 1 | (-162.0, -173.4) | 2.2 |
| (-99.9, -7.5) | 8 | (-100.4, -5.1) | 2.5 |
| (-32.4, 169.3) | 3 | (-31.5, 168.3) | 1.4 |
| (-50.3, -112.8) | 6 | (-47.7, -109.9) | 3.8 |
| (-100.0, 34.1) | 0 | (-101.9, 37.4) | 3.8 |
| (-150.9, -53.9) | 4 | (-150.6, -47.9) | 6.0 |
| (-92.8, -178.7) | 2 | (-95.2, 177.3) | 4.7 |
| (-142.3, 44.8) | 7 | (-143.0, 45.3) | 0.9 |
| (-62.3, -36.9) | 9 | (-58.8, -43.9) | 7.8 |

The plot below is the same assignment visually: red dots are the measured clusters, open squares are the predicted keys (0 free parameters), and arrows are the Hungarian assignment. ph2 is shown mod 360 in [0,360), so keys 1 (-173.4 deg) and 2 (+177.3 deg), which sit on opposite sides of the wrap in raw coordinates, appear next to each other near 180.

![mapping](assets/11-mapping.png)

![geometry](assets/06-geometry.png)

---

## 7. Solve run

`solve.py` connects, calls `simulate_user` 10 times, reads `base64 var/log/vendor/phy_ring0` after each call, splits the cumulative stream into the 10 per-call chunks, averages unit phasors at 300 bins, finds the dwell grid offset by minimizing smoothed speed at `o + 39*j`, measures each digit window, maps it to the nearest predicted digit and sends `unlock <PIN>` in the same connection.

The decoder was checked on the 7 previously captured sessions first: `callsA` 582711, `callsC` 536710, `callsD` 486383, `callsE` 845443, `callsF` 510158, `callsG` 608215, `calls` 630591. Two live runs gave PINs 391912 and 818969, both unlocked on the first attempt.

![solve](assets/07-solve.png)

---

## 8. Flag

```
flag{h0_h0_h0_y0u_g0_t0_n1c3_l157_f0r_n3x7_t3n_y34rs}
```

Solver: `solve.py` (attached). `analyze.py` prints the per-session dwells and the 10 clusters, `geom.py` prints the 12-key prediction table and the assignment, `make_figs.py` draws the analysis plots. Working notes are in `notes.md`.

## 9. Notes / what I learned

- The escrow PIN is a decoy; the real PIN lives for one connection only, and three misses rotate it and wipe the logs.
- The calibration files are the handout: every constant for the CSI model sits in a different file, and `touch_coord_masking` explains why coordinates never show up in the logs.
- Relative phase wraps at +-180 and keys 1 and 2 sit on opposite sides of the wrap, so everything uses circular distance.
