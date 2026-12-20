# Chainvote - BackdoorCTF 2026

| Player | Team | Division | Category |
|---|---|---|---|
| zham | 0xZen | Open | Crypto |

**Flag:** `flag{wh0_n33ds_st4k3_wh3n_y0u_c4n_f0rg3_th3_ch41n_v0t3}`

---

## 1. What we got

> A decentralized voting service. Flip proposal 2 to "passed" (it needs a unanimous stake-weighted yes) and get the Guardian to release the flag.
>
> `nc 136.71.32.116 6003`

`chainvote.zip` has `README.txt` and `chall.py`, and the README says `chall.py` is the exact code running on the server. No other files needed.

The service gives us a registrar `e = 65537`, our own private key (`you`, stake 0), the guardian public key, the release order, and the four users: alice (20), bob (20), carol (10), you (0). Proposal 2 needs `tally(proposal 2) >= 50`, so all of alice, bob and carol have to vote yes. We only know our own key, so first I need someone else's key.

![recon](assets/01-recon.png)

---

## 2. Reading `chall.py`

Three pieces matter.

`Chain.submit` signs a vote with a deterministic nonce: `r = H(d, user.x, height)`, `R = r*G`, `e = H(R, pk, proposal, ballot)`, `s = (r + e*sk) mod N`. If I know `d`, then `r` is known and `sk = (s - r) * e^-1 mod N` falls out of any block signed by that user. The genesis ledger already has proposal 1 blocks from alice, bob and carol.

`genRSA` is where `d` comes from. It picks `(g1, k1)` and `(g2, k2)` with the assertion `pow(digitsum(g) + k, k) == g`, then sets `p = nextprime(g1)`, `q = nextprime(g2)`, `phi = (p-1)(q-1)`, `d = e^-1 mod phi`. Write `g = b^k` with `b = digitsum(g) + k`. For a fixed `k`, `b` is at most about `9*k*log10(b) + k`, so there are only a few hundred valid `g` values in total. If I enumerate all of them and take `nextprime`, the set of possible RSA primes is tiny. Since `d` only depends on the pair `(p, q)`, I can enumerate every possible `d`.

`Guardian.checkpoint` signs a chain head with a biased nonce: `k = secrets.randbelow(1 << (256 - NONCE_BIAS_BITS))`, `R = k*G`, `e = H("checkpoint", R, pk, head)`, `s = (k + e*x) mod N`. `NONCE_BIAS_BITS = 6`, so `k < 2^250`. That is a hidden number problem, and the service lets me request up to 128 checkpoints.

`release` only checks the guardian signature over the public `order`, plus the proposal 2 tally. So the plan is: recover `d`, recover alice/bob/carol keys, vote yes, recover the guardian key from biased checkpoints, forge the release signature.

---

## 3. Recovering `d` and the three voters

For each `k` from 2 to 300, I looped `b` up to `9*(k*log10(b)+1)+k`, used a mod 9 prefilter (`digitsum(b^k) == b - k (mod 9)`), then checked `digitsum(b^k) + k == b`. That gave 343 valid `g` values. Taking `nextprime(g)` for all of them produced 343 unique primes, and pairing them (`p != q`, `gcd(65537, phi) == 1`) gave 58,653 candidate `d` values.

To match a candidate, I use block 0 from alice: `R_alice = r*G` with `r = H(d, alice.x, 0)`. Testing all candidates against `R_alice` finds the right `d`. It was candidate #6894 out of 58,653, with primes around 1090 bits, in 1.79 seconds.

Two speed bumps here:

- My first candidate set only included `g` up to 1024 bits (6,328 candidates) and matched nothing. The server's primes are around 1061-1123 bits, so I expanded to all 343 `g` values.
- The naive pure-Python scalar multiplication from `chall.py` takes ~22 ms per point (it does a modular inverse in every addition), so 58k candidates would take over 20 minutes. I wrote a fixed-base 8-bit windowed multiplier with Jacobian coordinates and no inversion until the end, which brought it to ~0.3 ms per scalar.

With `d` known, I recovered the keys from the proposal 1 blocks: `e = H(R, pk, 1, ballot)`, `r = H(d, pk.x, height)`, `sk = (s - r) * pow(e, -1, N) % N`. All three keys checked against their public keys. Then I logged in as alice, bob and carol through the `vote` command and voted yes on proposal 2. The tally counts distinct voter names with a non-zero ballot, so it became 50/50.

![d candidates](assets/05-candidates.png)

![registrar and votes](assets/02-registrar.png)

---

## 4. Guardian key from biased checkpoints

Collecting 80 checkpoints gives 80 equations:

```text
s_i = k_i + e_i * x  (mod N),   0 <= k_i < 2^250
```

where `e_i = H("checkpoint", R_i, pk, head_i)` is recomputed from the returned checkpoint JSON.

To squeeze out one more bit, I centered the nonces: replacing `s_i` by `(s_i - 2^249) mod N` makes the unknown `k_i - 2^249` lie in `[-2^249, 2^249)`.

Then it is the standard HNP lattice. For `m` signatures, dimension `m+2`: `m` rows with `N^2` on the diagonal, row `m` equal to `(e_1*N, ..., e_m*N, B, 0)` with `B = 2^250`, and row `m+1` equal to `(s'_1*N, ..., s'_m*N, 0, C)` where `s'_i = (s_i - 2^249) mod N` and the embedding constant `C` is around `0.3 * N * B * sqrt(m+2)`.

My first lattice had `C = B * sqrt(m)`, which is smaller than the target vector by a factor of `N`. LLL happily returned short rows whose last coordinate was a huge multiple of `C`, and dividing the wrong coordinate gave a bogus `x`. The embedding coordinate has to be on the order of the target norm, which is `~ N*B*sqrt(m)` in these scaled coordinates.

Other things that didn't work: `m = 40, 48, 56` were too few for plain LLL (dimension too large for the reduction quality), while `m = 64` and `m = 80` with the centered nonces worked. I also had no `fpylll` wheel on Windows and sympy's LLL took 27 seconds on a 22-dimensional test matrix, so I wrote the incremental LLL myself: numpy float64 QR for Gram-Schmidt, exact Python integer row operations, and a full GS recompute every 300 swaps. On 80 checkpoints it ran 92,223 steps and 46,074 swaps in about 55 seconds, then returned `x` with `x*G == pk`.

![hnp residuals](assets/06-hnp.png)

![guardian hnp](assets/03-hnp.png)

---

## 5. Forging the release

Now that I have `x`, the release signature is a normal ECDSA forge. Pick a random `k`, compute `R = k*G`, `e = H("release", R, pk, order)`, `s = (k + e*x) mod N`. I verified `s*G == R + e*pk` locally, then fed `R.x`, `R.y`, `s` to `release`. The server checked the tally (50/50) and the guardian signature, and printed the flag.

![solve](assets/04-solve.png)

---

## 6. Flag

```
flag{wh0_n33ds_st4k3_wh3n_y0u_c4n_f0rg3_th3_ch41n_v0t3}
```

Solver: `solve.py` (attached), ~60 seconds, most of it in the 82-dimensional LLL. Working notes are in `notes.md`.

---

## 7. Notes / what I learned

- The deterministic nonce `r = H(d, user.x, height)` means recovering `d` recovers every signer's key. `d` only depends on the prime pair, and `genRSA`'s digit-sum constraint leaves 343 candidate primes, so `d` is brute-forceable offline.
- With 6 bits of nonce bias, 80 checkpoints is enough for plain LLL once the nonces are centered. The embedding constant `C` has to sit on the order of the target norm `N*B*sqrt(m)`, not `B*sqrt(m)`.
- With no `fpylll` wheel on Windows, a numpy float64 QR Gram-Schmidt with exact Python integer row operations was enough for dimension 82: about 55 seconds for 80 samples.
