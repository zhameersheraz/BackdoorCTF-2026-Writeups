<p align="center">
  <img src="assets/mark.png" alt="BackdoorCTF 2026" width="120">
</p>

<h1 align="center">BackdoorCTF 2026 Write-ups</h1>

Solo entry at **BackdoorCTF 2026** in the Open division, playing as **zham** (team 0xZen).  
**15 of 30 challenges solved, 4,630 points, 153rd of 900+ teams.** All 15 solves are written up here with the challenge, the path that worked, terminal screenshots, analysis figures and the solver scripts.

Live site: **https://backdoorctf-2026-writeups.pages.dev**

## Results

| | |
|---|---|
| Rank | 153rd of 900+ teams |
| Points | 4,630 |
| Solved | 15 of 30 challenges |
| Hit rate | 54% (15 correct flags out of 28 tries) |
| Division | Open |
| Player | zham (0xZen) |
| Dates | December 19-20, 2026 |

Points and solve counts are the final board values; the solve receipt adds up to 4,630. Some write-ups quote the points as they stood when the challenge was solved, because dynamic scoring moved them during the event.

## The receipt

Newest solve first, exactly as the profile's solve receipt printed it.

| Challenge | Category | Points | Solved at | Write-up |
|---|---|---|---|---|
| Clearloom | Web | 452 | December 20, 2026 at 7:19 PM | [write-up](https://backdoorctf-2026-writeups.pages.dev/writeups/clearloom/) |
| Out of Scope | Misc | 391 | December 20, 2026 at 5:19 PM | [write-up](https://backdoorctf-2026-writeups.pages.dev/writeups/out-of-scope/) |
| waypoint | Pwn | 445 | December 20, 2026 at 4:26 PM | [write-up](https://backdoorctf-2026-writeups.pages.dev/writeups/waypoint/) |
| Understand The Flow | Rev | 413 | December 20, 2026 at 4:19 PM | [write-up](https://backdoorctf-2026-writeups.pages.dev/writeups/understand-the-flow/) |
| sstvDecoder | Pwn | 468 | December 20, 2026 at 2:04 PM | [write-up](https://backdoorctf-2026-writeups.pages.dev/writeups/sstvdecoder/) |
| Formforge | Web | 400 | December 20, 2026 at 1:23 PM | [write-up](https://backdoorctf-2026-writeups.pages.dev/writeups/formforge/) |
| fun-n-games | Rev | 338 | December 20, 2026 at 12:25 PM | [write-up](https://backdoorctf-2026-writeups.pages.dev/writeups/fun-n-games/) |
| NO HO HO | Misc | 439 | December 20, 2026 at 3:09 AM | [write-up](https://backdoorctf-2026-writeups.pages.dev/writeups/no-ho-ho/) |
| tetris | Rev | 250 | December 20, 2026 at 1:49 AM | [write-up](https://backdoorctf-2026-writeups.pages.dev/writeups/tetris/) |
| Chronicle | Pwn | 271 | December 20, 2026 at 1:39 AM | [write-up](https://backdoorctf-2026-writeups.pages.dev/writeups/chronicle/) |
| Chainvote | Crypto | 239 | December 20, 2026 at 1:32 AM | [write-up](https://backdoorctf-2026-writeups.pages.dev/writeups/chainvote/) |
| Muscleman | Pwn | 100 | December 20, 2026 at 12:47 AM | [write-up](https://backdoorctf-2026-writeups.pages.dev/writeups/muscleman/) |
| Dependency Hall | Misc | 224 | December 19, 2026 at 11:31 PM | [write-up](https://backdoorctf-2026-writeups.pages.dev/writeups/dependency-hell/) |
| couch potato | Misc | 100 | December 19, 2026 at 9:36 PM | [write-up](https://backdoorctf-2026-writeups.pages.dev/writeups/couch-potato/) |
| Welcome | Misc | 100 | December 19, 2026 at 8:01 PM | [write-up](https://backdoorctf-2026-writeups.pages.dev/writeups/welcome/) |
| **Total** | | **4,630** | | **15 write-ups** |

## Every challenge on the board

All 30 challenges as the CTF listed them, with final points, final solve counts, and whether I collected them.

| Category | Challenge | Points | Solves | Status | Solver |
|---|---|---|---|---|---|
| Misc | [couch potato](https://backdoorctf-2026-writeups.pages.dev/writeups/couch-potato/) | 100 | 520 | solved | [solve/couch-potato](solve/couch-potato) |
| Misc | [Welcome](https://backdoorctf-2026-writeups.pages.dev/writeups/welcome/) | 100 | 969 | solved | none |
| Misc | [Dependency Hall](https://backdoorctf-2026-writeups.pages.dev/writeups/dependency-hell/) | 224 | 375 | solved | [solve/dependency-hell](solve/dependency-hell) |
| Misc | [Out of Scope](https://backdoorctf-2026-writeups.pages.dev/writeups/out-of-scope/) | 391 | 236 | solved | [solve/out-of-scope](solve/out-of-scope) |
| Misc | [NO HO HO](https://backdoorctf-2026-writeups.pages.dev/writeups/no-ho-ho/) | 439 | 178 | solved | [solve/no-ho-ho](solve/no-ho-ho) |
| Misc | Drinks | 477 | 111 | not collected | - |
| Misc | Nameplate | 480 | 104 | not collected | - |
| Pwn | [Muscleman](https://backdoorctf-2026-writeups.pages.dev/writeups/muscleman/) | 100 | 475 | solved | [solve/muscleman](solve/muscleman) |
| Pwn | [Chronicle](https://backdoorctf-2026-writeups.pages.dev/writeups/chronicle/) | 271 | 342 | solved | [solve/chronicle](solve/chronicle) |
| Pwn | [waypoint](https://backdoorctf-2026-writeups.pages.dev/writeups/waypoint/) | 445 | 169 | solved | [solve/waypoint](solve/waypoint) |
| Pwn | [sstvDecoder](https://backdoorctf-2026-writeups.pages.dev/writeups/sstvdecoder/) | 468 | 129 | solved | [solve/sstvdecoder](solve/sstvdecoder) |
| Crypto | [Chainvote](https://backdoorctf-2026-writeups.pages.dev/writeups/chainvote/) | 239 | 365 | solved | [solve/chainvote](solve/chainvote) |
| Crypto | Non-Aligned Resonance | 410 | 215 | not collected | - |
| Crypto | Silicon Wrapped | 452 | 157 | not collected | - |
| Crypto | Your Year in Fraud | 467 | 132 | not collected | - |
| Crypto | matcha, miskti & marx | 489 | 76 | not collected | - |
| Crypto | unwRapped | 494 | 59 | not collected | - |
| Rev | [tetris](https://backdoorctf-2026-writeups.pages.dev/writeups/tetris/) | 250 | 357 | solved | [solve/tetris](solve/tetris) |
| Rev | [fun-n-games](https://backdoorctf-2026-writeups.pages.dev/writeups/fun-n-games/) | 338 | 288 | solved | [solve/fun-n-games](solve/fun-n-games) |
| Rev | [Understand The Flow](https://backdoorctf-2026-writeups.pages.dev/writeups/understand-the-flow/) | 413 | 211 | solved | [solve/understand-the-flow](solve/understand-the-flow) |
| Rev | Real Mario | 456 | 151 | not collected | - |
| Web | [Formforge](https://backdoorctf-2026-writeups.pages.dev/writeups/formforge/) | 400 | 227 | solved | [solve/formforge](solve/formforge) |
| Web | [Clearloom](https://backdoorctf-2026-writeups.pages.dev/writeups/clearloom/) | 452 | 157 | solved | [solve/clearloom](solve/clearloom) |
| Web | SnipStash | 473 | 119 | not collected | - |
| Web | WrapVault | 474 | 116 | not collected | - |
| Web | Gift Wrapper | 484 | 91 | not collected | - |
| Web | Cache Out! | 493 | 63 | not collected | - |
| Forensics | Up to Date | 435 | 183 | not collected | - |
| Forensics | Dead Ringer 1 | 492 | 68 | not collected | - |
| Forensics | Dead Ringer 2 | 499 | 31 | not collected | - |

## Repository layout

```
index.html                  home: hero, stats, the board, solve receipt, about
writeups/<slug>/index.html  the 15 write-up pages (built from markdown)
writeups/<slug>/writeup.md  markdown source for each write-up
writeups/<slug>/notes.md    working notes kept while solving
writeups/<slug>/assets/     original PNG screenshots and figures
solve/<slug>/               solve.py and helper scripts for each challenge
data/challenges.json        the board: 30 challenges, final points, solve counts, hooks
scripts/build.py            markdown -> HTML, image optimisation, sitemap, headers
scripts/make_art.py         aurora ribbons and OG cards, drawn with Pillow
scripts/make_mark.py        owl-shield logo -> header mark, favicon, touch icon
scripts/deploy.py           stage the site files and deploy to Cloudflare Pages
assets/                     built CSS, JS, self-hosted fonts, WebP images, OG cards
```

## Write-ups

- [Clearloom](https://backdoorctf-2026-writeups.pages.dev/writeups/clearloom/) — Web, 452 pts. An edge/Flask path mismatch, an SSRF and a uSVP lattice for the seal.
- [Out of Scope](https://backdoorctf-2026-writeups.pages.dev/writeups/out-of-scope/) — Misc, 391 pts. A C2PA hash exclusion, a hidden halftone bitmap and a 2048-bit time-lock.
- [waypoint](https://backdoorctf-2026-writeups.pages.dev/writeups/waypoint/) — Pwn, 445 pts. A LINK leaked before a NODE, a poisoned Scudo header, then setcontext(packet).
- [Understand The Flow](https://backdoorctf-2026-writeups.pages.dev/writeups/understand-the-flow/) — Rev, 413 pts. A UEFI PE with a canvas VM and one correct traversal order.
- [sstvDecoder](https://backdoorctf-2026-writeups.pages.dev/writeups/sstvdecoder/) — Pwn, 468 pts. A one-bit VIS oracle, tcache poisoning and House of Apple 2.
- [Formforge](https://backdoorctf-2026-writeups.pages.dev/writeups/formforge/) — Web, 400 pts. A style-tag parser split, a WebKit clone bug and strict-CSP exfiltration.
- [fun-n-games](https://backdoorctf-2026-writeups.pages.dev/writeups/fun-n-games/) — Rev, 338 pts. A ptrace wrapper, a per-move VM and the 9-bonus trail that survives.
- [NO HO HO](https://backdoorctf-2026-writeups.pages.dev/writeups/no-ho-ho/) — Misc, 439 pts. A decoy escrow PIN and ten CSI fingerprints from the calibration files.
- [tetris](https://backdoorctf-2026-writeups.pages.dev/writeups/tetris/) — Rev, 250 pts. Two VMs, cancelling XOR masks and 30 placements that unlock the digest.
- [Chronicle](https://backdoorctf-2026-writeups.pages.dev/writeups/chronicle/) — Pwn, 271 pts. A dangling journal pointer, a PIE leak and an rt_sigreturn chain on Scudo.
- [Chainvote](https://backdoorctf-2026-writeups.pages.dev/writeups/chainvote/) — Crypto, 239 pts. Deterministic nonces, 58,653 candidate keys and a biased HNP lattice.
- [Muscleman](https://backdoorctf-2026-writeups.pages.dev/writeups/muscleman/) — Pwn, 100 pts. 256 bytes into musl's stderr and a fake FILE that calls system('/bin/sh').
- [Dependency Hall](https://backdoorctf-2026-writeups.pages.dev/writeups/dependency-hell/) — Misc, 224 pts. 22,691 wheels, 251 Latin squares and a linear system over Z/7.
- [couch potato](https://backdoorctf-2026-writeups.pages.dev/writeups/couch-potato/) — Misc, 100 pts. RC-5, HDMI-CEC and Teletext: reconstructing Grandpa's remote session.
- [Welcome](https://backdoorctf-2026-writeups.pages.dev/writeups/welcome/) — Misc, 100 pts. The opening announcement, submitted one minute later.

## Build it yourself

```bash
python -m pip install -r scripts/requirements.txt
python scripts/make_art.py     # optional: regenerate ribbons and OG cards
python scripts/make_mark.py    # optional: regenerate the logo mark and icons
python scripts/build.py        # rebuild index.html, the 15 pages, sitemap, headers
```

`build.py` reads `data/challenges.json` and `writeups/<slug>/writeup.md`, converts the markdown, optimises every screenshot to WebP (with a 720px variant for phones), and writes the static pages. No JavaScript framework, no client-side markdown parser.

## Deploy

Live at <https://backdoorctf-2026-writeups.pages.dev> on Cloudflare Pages (project `backdoorctf-2026-writeups`, static, no build step).

```bash
python scripts/build.py        # rebuild the pages
python scripts/deploy.py       # stage the site files in .deploy/ and push with wrangler
```

`deploy.py` copies only what the browser requests into `.deploy/` before calling `wrangler pages deploy`, so the original PNGs, font sources and markdown stay out of the upload. `_headers` sets a CSP and cache policy, `404.html` is picked up automatically, and `sitemap.xml` / `robots.txt` are generated.

## Design notes

The site borrows BackdoorCTF's own language rather than a generic template: a near-black ground, one coral signal, prismatic light ribbons, a pill nav, category-coloured glass cards, a cream solve receipt with a scalloped edge, and progress bars per category. Type is Outfit for display, Schibsted Grotesk for body and JetBrains Mono for labels, all self-hosted. The ribbons and OG cards are drawn from scratch by `scripts/make_art.py`; the header mark and favicon come from the official BackdoorCTF owl-shield logo via `scripts/make_mark.py`. Every page passes the [Impeccable](https://github.com/pbakaus/impeccable) detector with zero anti-patterns.

## Credits

Challenge names, points and solve counts belong to BackdoorCTF 2026 and its authors. The write-ups, solvers and notes are mine.

## License

MIT. See [LICENSE](LICENSE).
