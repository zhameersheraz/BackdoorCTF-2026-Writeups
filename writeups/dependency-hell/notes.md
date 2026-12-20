# dependency-hell scratch notes

- 21:57 unzip -l dependency-hell.zip -> README.txt + 22691 whl, 17 MB. README: pip install --no-index --find-links wheels "flagchecker[strict]", cp 3.9.18 linux x86_64, flag-bit-NNN = bit NNN (8 bits/char MSB first), "same bits in every valid resolution", "resolvers can use many GB of RAM".
- parse.py -> extract wheels, metadata parse. first try unzipped only half the wheels (extraction died), switched to reading whl straight from the zip with zipfile + BytesIO. 0 bad, 1124 canonical names, 101043 Requires-Dist.
- markers: 72809 plain / 14112 python_version < "3.10" / 14112 >= "3.10" / 10 extra == "strict". on 3.9.18 only the < branch is live (it's the flag-bit pins on the hubs; both branches have the same bits).
- package groups by version count:
  1 pkg x1  flagchecker (319 deps: 309 plain + 10 strict)
  288 x2    flag-bit-000..287
  255 x7    leaves, no deps
  58 x49    hubs (2 leaves + 4-5 flag-bits)
  261 x61   tables (3 leaves + 1 child)
  261 x6    children (2 deps, !=x,!=y -> 5 of 7 allowed)
- table version usable iff 3 leaf pins pass the child masks -> 49 of 61 rows. so each table = 49 allowed (a,b,c) triples.
- 22:00 build_sat.py: one-hot per version, 22691 vars, ~150k clauses, cadical. ran 20 min, nothing.
- 22:06 ac3.py: propagation, removes nothing.
- 22:07 csp.py / 22:12 csp2.py: DFS, way too slow.
- 22:13 local.py: min-conflicts, best ~92 violated, stuck.
- 22:22 pip install ortools; 22:25 cpsat.py: 255 IntVars, 261 AddAllowedAssignments (49 tuples each), built in 10 s, 600 s timeout -> UNKNOWN.
- 22:25 looked at the tables themselves. 251/261 are Latin squares of order 7. other 10 have one (a,b) cell free in c + 6x6 Latin square -> exactly the 10 extra == "strict" pkgs.
- checked isotopy: every Latin table has bijections a,b,g with g(c) = a(a) + b(b) mod 7. shared-leaf local coords are affine (u*x+w) -> 66/66 pairs.
- 22:31 lin7.py: global coord per leaf, 251 linear eqs mod 7. RREF: rank 251, consistent, 4 free vars (py-e7c-e8d, py-e7d-df1, py-edb-9ef, py-f02-78d) -> 2401 candidates.
- BUG: enumeration said 0 candidates pass all 261 tables. was checking the coordinate vector against the tables (version indices). inverse map per leaf -> exactly 1 of 2401.
- the 10 strict tables don't contain the 4 free leaves but pivots depend on free vars, so they still discriminate the 2401.
- 22:33 solve_final.py: leaves fixed -> unique row per table, unique version per hub -> 288 bits (57 hubs x5 + 1 hub x3). verify all chosen wheels Requires-Dist with packaging (extra=strict on flagchecker): 1124/1124 pkgs, 0 violations.
- bits -> flag{pubgrub_cant_do_linear_algebra}

## Figures (assets/)

- 05-latin.png: one real Latin table in Z/7 coordinates (g(c)=alpha(a)+beta(b)) and the sparsity pattern of the 251x255 system with the 4 free columns.
- 06-search.png: 2401 linear-system solutions filtered by the 261 tables, down to 1 at table #140.
- make_figs.py regenerates 05..06 from meta2.pkl.
