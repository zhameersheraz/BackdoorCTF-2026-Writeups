# chainvote scratch notes

- 00:31 unzip chainvote.zip -> README.txt + chall.py (5576 B). Service: nc 136.71.32.116 6003. Banner: registrar e=65537, your sk, guardian pk, release order, total stake 50 (alice 20, bob 20, carol 10, you 0).
- 00:33 chall.py:
  - Chain.submit: r = H(d, user.x, height), R = rG, e = H(R, pk, proposal, ballot), s = r + e*sk mod N. deterministic nonce, if d known -> sk = (s-r)/e.
  - genesis ledger: alice yes prop1 h0, bob yes prop1 h1, carol no prop1 h2 (ballot (0,0)).
  - genRSA: assert pow(digitsum(g)+k, k) == g for g1,g2; p=nextprime(g1), q=nextprime(g2); d = e^-1 mod (p-1)(q-1).
  - Guardian.checkpoint: k = randbelow(2^250), e = H("checkpoint", R, pk, head), s = k + e*x mod N. limit 128.
  - tally: distinct voter names with proposal==2 and ballot != (0,0); need 50.
  - release: verify guardian sig over public order, then print FLAG if tally >= 50.
- 00:40 enumerate g = b^k with digitsum(g)+k=b, k=2..300, b <= 9*(k*log10(b)+1)+k, mod9 filter -> 343 valid g. nextprime all -> 343 unique primes. pairs with gcd(65537,phi)=1 -> 58653 candidate d.
- 00:44 naive mul 22ms/scalar -> 58k would be 20+ min. wrote 8-bit windowed fixed-base Jacobian mul (0.3ms/scalar, no inversion for equality check). d matched block0 alice: r=H(d, alice.x, 0), rG == R_alice. candidate #6894/58653, max prime ~1090 bits, 1.79s.
- 00:46 first tried only primes <=1024 bits (6328 cands) -> no match; server primes ~1061-1123 bits. expanded to all 343 g.
- 00:48 recovered alice/bob/carol sk from prop1 blocks, verified against pk. voted yes as each -> tally 50/50 (voters alice,bob,carol).
- 00:50 HNP: 80 checkpoints, s_i = k_i + e_i*x mod N, k_i < 2^250. centered: s'_i = s_i - 2^249, k'_i in [-2^249, 2^249).
- lattice dim 82: m rows N^2*I, row (e_i*N, B, 0), row (s'_i*N, 0, C), B=2^250, C ~ 0.3*N*B*sqrt(m+2).
- BUG 1: C = B*sqrt(m) (missing N) -> LLL rows had last coord multiples of C, wrong x. fixed C ~ N*B*sqrt(m)*0.3.
- BUG 2: fpylll no Windows wheel, sympy LLL 27s at dim 22 -> wrote incremental LLL with numpy float64 QR GS + exact int rows + GS recompute every 300 swaps.
- m=40/48/56 failed, m=64/80 with centered nonces worked. m=80: 92223 steps, 46074 swaps, ~55s. x verified xG == pk.
- 01:00 forge: random k, R=kG, e=H("release", R, pk, order), s=k+e*x mod N; local verify sG == R + e*pk. submit release -> flag{wh0_n33ds_st4k3_wh3n_y0u_c4n_f0rg3_th3_ch41n_v0t3}.
- 01:05 bundled solver, final run 60s, screenshots + writeup.

## Figures (assets/)

- 05-candidates.png: 58,653 candidate d values by max-prime bit length, and the scan that hit #6894 (1090 bits).
- 06-hnp.png: recovered nonces k_i / 2^250 for the 80 checkpoints (all under the bound, uniform), from dryrun_x.pkl.
- make_figs.py regenerates 05..06 from cand_d_all.pkl and dryrun_x.pkl.
