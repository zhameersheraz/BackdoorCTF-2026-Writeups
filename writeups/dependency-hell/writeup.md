# Dependency Hall - BackdoorCTF 2026

| Player | Team | Division | Category |
|---|---|---|---|
| zham | 0xZen | Open | Misc |

**Flag:** `flag{pubgrub_cant_do_linear_algebra}`

---

## 1. What we got

> Our intern pushed `flagchecker` to the internal package index on Friday. CI has been stuck on "Resolving dependencies..." ever since.
>
> ```
> pip install --no-index --find-links wheels "flagchecker[strict]"
> ```
>
> The build machine runs CPython 3.9.18 on Linux x86_64. Work out which versions it should have installed.

README also says: the resolved version of `flag-bit-NNN` is bit NNN of the flag, 8 bits per ASCII char, MSB first, and "on the build machine the flag-bit versions are the same in every valid resolution". Plus a warning that real resolvers can eat many GB of RAM on this index.

`dependency-hell.zip` = `README.txt` + 22,691 `.whl` files, metadata only, ~780 bytes each.

Didn't extract them: I read each wheel straight from the outer zip with `zipfile` + `io.BytesIO`, parsed `*.dist-info/METADATA` with `packaging`, and evaluated markers with `default_environment()` overridden for 3.9.18/linux/x86_64.

![recon](assets/01-recon.png)

---

## 2. What's in the index

101,043 `Requires-Dist` lines: 72,809 plain, 14,112 `python_version < "3.10"`, 14,112 `>= "3.10"` (same flag-bit pins in both branches), and 10 `extra == "strict"`. On 3.9.18 only the `< "3.10"` branch is live.

1,124 canonical package names, grouped by version count:

- `flagchecker`: 1 version, 319 deps (309 plain + 10 `strict`)
- `flag-bit-000..287`: 288 packages x 2 versions (bit 0 / 1)
- 255 **leaves** x 7 versions, no deps
- 58 **hubs** x 49 versions, each pins 2 leaves + 4-5 flag-bit packages
- 261 **tables** x 61 versions, each pins 3 leaves + one **child** (`==`)
- 261 **children** x 6 versions, 2 deps each with `!=x,!=y` masks (5 of 7 allowed per leaf)

How a table works: each of its 61 versions pins 3 leaf versions and one child version. The child has 6 versions, and each child version forbids 2 of the 7 versions of two of those leaves. Only 49 of the 61 table versions pass the child's masks, so each table is a set of 49 allowed `(a,b,c)` leaf triples.

`flagchecker` depends on all 261 tables and all 58 hubs with no specifier; the 10 `strict` deps are exactly the 10 non-Latin tables below.

![index and tables](assets/02-tables.png)

---

## 3. Tried solvers first, didn't work

- **python-sat / cadical**: one-hot per version, 22,691 vars, ~150k clauses, ran 20 min, nothing.
- **OR-Tools CP-SAT**: 255 `IntVar`s + 261 `AddAllowedAssignments` tables of 49 tuples, built in 10 s, 600 s timeout, `UNKNOWN`.
- **min-conflicts local search**: stuck at ~90 violated constraints. **AC-3**: removed nothing.

Scripts from these attempts are attached (`build_sat.py`, `cpsat.py`, `local.py`).

---

## 4. The tables are Z/7 Latin squares

251 of the 261 tables are Latin squares of order 7: 49 triples, every pair of leaves appears exactly once, every row/column is a permutation of `0..6`. A random 49-of-61 subset never looks like that, so the generator must have used an algebraic rule.

So I checked if they're isotopes of Z/7: whether there are bijections `α, β, g` with `g(c) = α(a) + β(b) (mod 7)` on all 49 triples. Fitting per table (row 0 gives `g`, then `β` and `α` from row/column 0, brute-forcing the 7! reindexings only if needed) works for all 251.

The other 10 tables (the `strict` ones) are odd: one cell `(a*, b*)` allows all 7 values of `c`, and the other 42 triples form a 6x6 Latin square. I thought these broke the model for a while, but they don't, they're just not linear themselves.

For every leaf shared between two tables I fitted `loc2 = u*loc1 + w (mod 7)` and all pairs came out affine, so there's a single global coordinate `x_leaf in Z/7` per leaf. Each Latin table then becomes one linear equation mod 7:

```
u_C*x_C + w_C = u_A*x_A + w_A + u_B*x_B + w_B  (mod 7)
```

251 equations, 255 unknowns, RREF mod 7: **rank 251, 4 free variables** (`py-e7c-e8d`, `py-e7d-df1`, `py-edb-9ef`, `py-f02-78d`), so 7^4 = **2401** candidates.

Enumerating them: **exactly 1** satisfies all 261 tables. The 10 strict tables don't even mention the 4 free leaves, but every pivot is an affine function of the free vars, so they still cut the 2401 down to one.

One bug here: my first enumeration said 0 candidates pass the tables, because I compared the Z/7 coordinate vector directly against the tables of version indices. Mapping coordinates back through the inverse per-leaf maps gave 1.

![latin and system](assets/05-latin.png)

![candidate search](assets/06-search.png)

![gf7](assets/03-gf7.png)

---

## 5. Bits and verification

With the leaves fixed, each table package has exactly one matching row, and each hub has exactly one matching version: 288 flag-bit packages (57 hubs x 5 bits + 1 hub x 3 bits). I then re-checked every chosen wheel's `Requires-Dist` with `packaging` (`extra="strict"` for flagchecker): **1,124/1,124 packages pinned, 0 violations, 288/288 bits**.

288 bits, 8 per char, MSB first -> `flag{pubgrub_cant_do_linear_algebra}`.

![solve](assets/04-solve.png)

---

## 6. Flag

```
flag{pubgrub_cant_do_linear_algebra}
```

Solver: `solve.py` (attached), ~30 s, most of it parsing the 22,691 METADATA files. Working notes are in `notes.md`.

---

## 7. Notes / what I learned

- General-purpose solvers (SAT, CP-SAT, local search) stalled on 22,691 versions. Looking at the tables showed 251 of 261 are order-7 Latin squares, which turns the version choice into a linear system over Z/7.
- The global system has rank 251 and 4 free variables, leaving 2401 candidates; the 10 strict tables cut those down to 1.
- One mapping bug, comparing coordinates against version indices instead of inverting the per-leaf map, made the filter look empty. Verify the representation before trusting a zero.
