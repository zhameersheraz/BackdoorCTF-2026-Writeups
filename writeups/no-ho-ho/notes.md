# NO HO HO - working notes

Challenge: BackdoorCTF 2026, Misc, 466 pts, 134 solves, author lime_for_snake.
Endpoint: `136.71.32.116:6005` (fake shell `diag@chimney-lock:/$`).
Flag: `flag{h0_h0_h0_y0u_g0_t0_n1c3_l157_f0r_n3x7_t3n_y34rs}`

## Shell

- Commands: ls, cd, pwd, cat, head, tail, stat, xxd, base64, clear, exit, `simulate_user`, `unlock <PIN>`.
- No pipes or redirection in the fake shell (`|` gives "unsupported shell syntax").
- `simulate_user` works 10 times per connection, then "Session user interaction limit reached."
- State is per connection: `latch_audit` starts at attempts=0 on every new connection, and the PIN differs per connection.
- unlock failures: 1st "oh you are going to naughty list" (remaining 2), 2nd "Invalid PIN: chimney lock remains sealed; stockings stay empty." (remaining 1), 3rd "[LOCKOUT] 3 failed unlock attempts! Rotating session PIN and resetting filesystem."

## Static files that matter

- `etc/security/se_escrow` + `etc/security/se_escrow_backup`: scrypt(n=8192,r=8,p=1) envelope, HMAC-SHA256 tag, SHA-256 counter keystream. Offline brute force of the 6-digit PIN: 891225 -> `{'device': 'chimney-lock-01', 'escrow_pin': '891225', 'status': 'VALID'}`. Rejected live, it is a decoy.
- `lib/firmware/brcm/nvram_cal`: rxchain 7, txchain 1, band5g_mhz 5240, lna0 (5,-10), lna1 (39,-10), lna2 (5,40) mm, pa_pos (22,-15) mm. pa cancels in relative phase.
- `etc/board/rev2_cal`: pcb_eps_eff 3.42, ch_skew_mm 12.0,21.4,31.7.
- `etc/board/enclosure_map`: panel_origin_offset_mm 2.5,-4.5.
- `system/ui/input_map`: lcd_density_dpi 420, cols_px [180,360,540], rows_px [400,580,760,940], keys 1-9,*0#.
- `lib/firmware/brcm/fw_manifest`: capture_cap 10.

## phy_ring0

- 24-byte records: float32 ts, u32 0x62a0b (constant), u32 0x35bd6 + jitter, 3x complex int16 (I/Q).
- One `simulate_user` appends ~590-660 records; cumulative file.
- ts step doubles per call; gaps between calls grow roughly x2. Same waveform in normalized time.
- Relative phases z1 = c1*conj(c0), z2 = c2*conj(c0). Averaging unit phasors over 10 calls at M=300 bins gives |R| ~ 0.99 plateaus: home, 6 digit dwells, home.
- Dwell grid: bins 15 + 39*j, offset ~16.5 found by minimizing smoothed speed.

## Model

```
phi_i(P) = -360 * (d_i/lambda0 + skew_i/lambda_eff)
lambda0   = 299.792458/5.24 = 57.2123 mm
lambda_eff = lambda0/sqrt(3.42) = 30.9369 mm
keys: x = cols_px*25.4/420 + 2.5 = 13.386, 24.271, 35.157
      y = rows_px*25.4/420 - 4.5 = 19.690, 30.576, 41.462, 52.348
ph1 = phi_1 - phi_0, ph2 = phi_2 - phi_0
```

Cluster to key mapping (rms 4.23 deg, margins 27+ deg):

| key | pred (ph1, ph2) | cluster |
|---|---|---|
| 1 | (-162.0, -173.4) | (-162.9, -175.4) |
| 2 | (-95.2, 177.3) | (-92.8, -178.7) |
| 3 | (-31.5, 168.3) | (-32.4, 169.3) |
| 4 | (-150.6, -47.9) | (-150.9, -53.9) |
| 5 | (-98.4, -81.6) | (-98.3, -85.7) |
| 6 | (-47.7, -109.9) | (-50.3, -112.8) |
| 7 | (-143.0, 45.3) | (-142.3, 44.8) |
| 8 | (-100.4, -5.1) | (-99.9, -7.5) |
| 9 | (-58.8, -43.9) | (-62.3, -36.9) |
| 0 | (-101.9, 37.4) | (-100.0, 34.1) |

## Captured sessions (decoded PINs)

| dir | PIN |
|---|---|
| callsA | 582711 |
| callsC | 536710 |
| callsD | 486383 |
| callsE | 845443 |
| callsF | 510158 |
| callsG | 608215 |
| calls | 630591 |

Live runs: PIN 391912 (first unlock), PIN 818969 (second run, same flag).

## Dead ends / false starts

- Escrow PIN 891225 (scrypt brute force): rejected, counts as an attempt.
- APDU spool: 6 AES-GCM frames per call, no key on disk, never needed.
- mqtt pub_queue digest, opt_amb, mems_fifo, rail_samp0, flue_therm: identical across sessions, decoys.
- Free-lambda fit: lambda 59.15, offsets -109.01/+134.28, rms 3.4 deg over the cluster means; the offsets match 360*skew/lam_eff, which pointed at the zero-free-parameter model.
- `lambda_eff` for the air path (with skew) does not fit (rms 49 deg); air path is free-space lambda0, skew enters as a constant phase offset only.
- Arch in ph2 during transitions: caused by the smooth move between keys, not by a z-height touch model; plateau windows around the dwell centers are clean (|R| 0.99).

## Figures (assets/)

- 01-recon, 02-calib, 03-escrow, 04-logs, 05-dwells, 06-geometry, 07-solve: terminal screenshots rendered by make_shots.py from real outputs.
- 08-setup.png: board layout (keys + LNAs in mm) and predicted relative phases for all 12 keys.
- 09-trajectory.png: per-call ph1 vs 10-call average, averaged ph1/ph2 trajectory with dwell grid, coherence |R|.
- 10-clusters.png: 42 dwell observations from 7 sessions with the 10 cluster centers.
- 11-mapping.png: measured clusters vs predicted keys with the Hungarian assignment arrows.
- make_figs.py regenerates 08..11 from the captures.

## Files (work/no-ho-ho)

- solve.py: live solver (connect, 10x simulate_user, decode, unlock).
- analyze.py: per-session dwells and 10 clusters.
- geom.py: 12-key prediction and Hungarian assignment.
- make_shots.py: renders the terminal screenshots in writeups/no-ho-ho/assets.
- make_figs.py: renders the analysis figures 08..11.
- captures: callsA..callsG, calls (10 calls each), static/ (all cat/base64 captures).
- earlier exploratory scripts: csi.py, seg8.py, dwells.py, extract.py, fit*.py, crack.py, ref_scrypt.py, talk.py, capture_calls.py.
