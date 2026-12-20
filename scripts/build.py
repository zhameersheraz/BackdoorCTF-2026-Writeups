#!/usr/bin/env python3
"""Builds the static BackdoorCTF 2026 write-ups site.

Run from the repo root:

    python scripts/build.py

Reads data/challenges.json and writeups/<slug>/writeup.md, writes index.html,
writeups/<slug>/index.html, optimised WebP images under assets/<slug>/,
sitemap.xml, robots.txt, 404.html, _headers and assets/code.css.
"""
import html
import json
import os
import re
import shutil
import sys
from datetime import datetime

import markdown
from bs4 import BeautifulSoup
from PIL import Image
from pygments import highlight as pyg_highlight
from pygments.formatters import HtmlFormatter
from pygments.lexers import TextLexer, get_lexer_by_name
from pygments.styles import get_style_by_name
from pygments.util import ClassNotFound

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SITE = "https://backdoorctf-2026-writeups.pages.dev"
REPO = "https://github.com/zhameersheraz/BackdoorCTF-2026-Writeups"
PORTFOLIO = "https://zhameer.tampugao.workers.dev/writeups"

DATA = json.load(open(os.path.join(ROOT, "data", "challenges.json"), encoding="utf-8"))
EV = DATA["event"]
CATS = {c["slug"]: c for c in DATA["categories"]}
CHALLENGES = DATA["challenges"]
BY_SLUG = {c["slug"]: c for c in CHALLENGES}
WRITTEN = [c for c in CHALLENGES if c["writeup"]]
# newest solve first, the order the receipt prints
RECEIPT = sorted([c for c in CHALLENGES if c["solved"]], key=lambda c: c["solved_at"], reverse=True)

CAT_LABEL = {c["slug"]: c["name"] for c in DATA["categories"]}

# --------------------------------------------------------------------- icons

ICON = {
    "arrow-ur": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M7 17 17 7M9 7h8v8"/></svg>',
    "arrow-r": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12h14M13 6l6 6-6 6"/></svg>',
    "arrow-l": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M19 12H5M11 18l-6-6 6-6"/></svg>',
    "check": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 6 9 17l-5-5"/></svg>',
    "github": '<svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M12 .5C5.65.5.5 5.65.5 12a11.5 11.5 0 0 0 7.86 10.92c.58.1.79-.25.79-.56v-2c-3.2.7-3.88-1.37-3.88-1.37-.53-1.34-1.29-1.7-1.29-1.7-1.05-.72.08-.7.08-.7 1.16.08 1.77 1.2 1.77 1.2 1.03 1.77 2.7 1.26 3.36.96.1-.75.4-1.26.73-1.55-2.55-.29-5.24-1.28-5.24-5.7 0-1.26.45-2.29 1.19-3.1-.12-.29-.52-1.46.11-3.05 0 0 .97-.31 3.18 1.18a11 11 0 0 1 5.79 0c2.2-1.49 3.17-1.18 3.17-1.18.63 1.59.23 2.76.12 3.05.74.81 1.18 1.84 1.18 3.1 0 4.43-2.69 5.4-5.25 5.69.41.36.78 1.06.78 2.14v3.17c0 .31.2.67.8.56A11.5 11.5 0 0 0 23.5 12C23.5 5.65 18.35.5 12 .5Z"/></svg>',
    "copy": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h10"/></svg>',
    "key": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="8" cy="15" r="4"/><path d="m11 12 8-8M15 8l3 3M18 5l2 2"/></svg>',
    "doc": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/></svg>',
    "menu": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M4 7h16M4 12h16M4 17h16"/></svg>',
    "chevron": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m6 9 6 6 6-6"/></svg>',
}

MARK = (
    '<svg viewBox="0 0 32 32" aria-hidden="true">'
    '<rect x="1" y="1" width="30" height="30" rx="9" fill="#1a191e" stroke="rgba(255,255,255,.16)"/>'
    '<path d="M10 24V13.5a6 6 0 0 1 12 0V24" fill="none" stroke="#ff8577" stroke-width="2.6" stroke-linecap="round"/>'
    '<circle cx="16" cy="17" r="2.1" fill="#f5f1e8"/>'
    '<rect x="15" y="18.2" width="2" height="4" rx="1" fill="#f5f1e8"/>'
    "</svg>"
)

# --------------------------------------------------------------------- helpers


def esc(s):
    return html.escape(str(s), quote=True)


def fmt_short(iso):
    d = datetime.fromisoformat(iso)
    h = d.hour % 12 or 12
    ampm = "AM" if d.hour < 12 else "PM"
    return f"{d.strftime('%b')} {d.day}, {d.year} · {h}:{d.minute:02d} {ampm}"


def fmt_receipt(iso):
    d = datetime.fromisoformat(iso)
    h = d.hour % 12 or 12
    ampm = "AM" if d.hour < 12 else "PM"
    return f"{d.strftime('%B')} {d.day}, {d.year} at {h}:{d.minute:02d} {ampm}"


def head(title, desc, canonical, og_image, body_class="", og_type="website", extra=""):
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(title)}</title>
<meta name="description" content="{esc(desc)}">
<link rel="canonical" href="{esc(canonical)}">
<meta name="theme-color" content="#0f0f11">
<meta name="color-scheme" content="dark">
<meta property="og:type" content="{og_type}">
<meta property="og:site_name" content="BackdoorCTF 2026 write-ups">
<meta property="og:title" content="{esc(title)}">
<meta property="og:description" content="{esc(desc)}">
<meta property="og:url" content="{esc(canonical)}">
<meta property="og:image" content="{esc(og_image)}">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="{esc(title)}">
<meta name="twitter:description" content="{esc(desc)}">
<meta name="twitter:image" content="{esc(og_image)}">
<link rel="icon" href="/assets/favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="/assets/site.css">
{extra}<script src="/assets/site.js" defer></script>
</head>
<body class="{body_class}">
<a class="skip" href="#main">Skip to content</a>
"""


def topbar(active=""):
    links = [("board", "/#board", "Board"), ("receipt", "/#receipt", "Receipt"), ("about", "/#about", "About")]
    nav = "".join(
        f'<a href="{href}"{" class=\"is-on\"" if key == active else ""}>{label}</a>' for key, href, label in links
    )
    return f"""<header class="topbar">
  <div class="wrap">
    <div class="topbar-inner">
      <a class="brand" href="/" aria-label="BackdoorCTF 2026 write-ups, home">
        {MARK}
        <span class="brand-text"><b>BackdoorCTF 2026</b><small>write-ups by zham</small></span>
      </a>
      <nav class="pillnav" id="pillnav" aria-label="Main">{nav}</nav>
      <div class="topbar-actions">
        <a class="ghost-btn" href="{REPO}" target="_blank" rel="noopener">{ICON['github']}<span>GitHub</span></a>
        <button class="menu-btn" type="button" aria-label="Open menu" aria-expanded="false" aria-controls="pillnav">{ICON['menu']}</button>
      </div>
    </div>
  </div>
</header>
"""


def footer():
    return f"""<footer class="site-foot">
  <div class="wrap foot-inner">
    <span class="foot-brand">{MARK} zham · 0xZen · Open division</span>
    <nav class="foot-links" aria-label="Elsewhere">
      <a href="{REPO}" target="_blank" rel="noopener">GitHub repo</a>
      <a href="{PORTFOLIO}" target="_blank" rel="noopener">Portfolio write-ups</a>
      <a href="{SITE}/">backdoorctf-2026-writeups.pages.dev</a>
    </nav>
    <p class="foot-note">BackdoorCTF 2026 write-ups by zham. Static site, deployed on Cloudflare Pages.</p>
  </div>
</footer>
"""


def flag_spoiler(flag):
    f = esc(flag)
    return f"""<details class="flag-spoiler">
  <summary>
    <span class="fs-icon">{ICON['key']}</span>
    <span class="fs-text"><span class="fs-closed">Reveal flag</span><span class="fs-open">Flag revealed</span></span>
    <span class="fs-hint">spoiler</span>
  </summary>
  <div class="flag-body">
    <code>{f}</code>
    <button class="copy-btn" type="button" data-copy="{f}">{ICON['copy']}<span class="copy-label">Copy</span></button>
  </div>
</details>"""


# ------------------------------------------------------------------ images

_IMG_CACHE = {}


def optimize_image(slug, rel_src):
    """Returns dict with webp urls and intrinsic size for a source image."""
    key = (slug, rel_src)
    if key in _IMG_CACHE:
        return _IMG_CACHE[key]
    src = os.path.join(ROOT, "writeups", slug, rel_src)
    if not os.path.exists(src):
        raise FileNotFoundError(src)
    stem = os.path.splitext(os.path.basename(rel_src))[0]
    out_dir = os.path.join(ROOT, "assets", slug)
    os.makedirs(out_dir, exist_ok=True)
    full = os.path.join(out_dir, f"{stem}.webp")
    small = os.path.join(out_dir, f"{stem}-720.webp")
    im = Image.open(src)
    if im.mode in ("RGBA", "LA", "P"):
        im = im.convert("RGBA")
    else:
        im = im.convert("RGB")
    w, h = im.size
    full_w = min(w, 1600)
    if full_w != w:
        full_im = im.resize((full_w, round(h * full_w / w)), Image.LANCZOS)
    else:
        full_im = im
    full_h = full_im.height
    if not os.path.exists(full) or os.path.getmtime(full) < os.path.getmtime(src):
        full_im.save(full, "WEBP", quality=90, method=6)
    has_small = w > 860
    small_w = 720
    small_h = round(h * small_w / w)
    if has_small:
        if not os.path.exists(small) or os.path.getmtime(small) < os.path.getmtime(src):
            sm = im.resize((small_w, small_h), Image.LANCZOS)
            sm.save(small, "WEBP", quality=84, method=6)
    info = {
        "url": f"/assets/{slug}/{stem}.webp",
        "small": f"/assets/{slug}/{stem}-720.webp" if has_small else None,
        "w": full_w,
        "h": full_h,
        "sw": small_w if has_small else None,
        "sh": small_h if has_small else None,
    }
    _IMG_CACHE[key] = info
    return info


# ------------------------------------------------------------------ markdown

FENCE_RE = re.compile(r"^```([A-Za-z0-9_+-]*)[ \t]*\n(.*?)^```[ \t]*$", re.M | re.S)
LANG_LABEL = {
    "console": "terminal",
    "sh": "shell",
    "js": "javascript",
    "cpp": "c++",
    "asm": "asm",
    "text": "text",
    "python": "python",
    "html": "html",
    "json": "json",
}


def render_code(lang, code):
    lang = (lang or "text").lower()
    code = code.rstrip("\n")
    try:
        lexer = get_lexer_by_name(lang, stripnl=False, ensurenl=False)
    except ClassNotFound:
        lexer = TextLexer(stripnl=False, ensurenl=False)
    inner = pyg_highlight(code, lexer, HtmlFormatter(nowrap=True, style="one-dark"))
    label = LANG_LABEL.get(lang, lang)
    return (
        '<div class="code-block">'
        f'<div class="code-head"><span class="code-lang">{esc(label)}</span>'
        f'<button class="code-copy" type="button" data-copy-code aria-label="Copy code">{ICON["copy"]}<span class="copy-label">Copy</span></button></div>'
        f'<pre><code class="language-{esc(lang)}">{inner}</code></pre>'
        "</div>"
    )


def md_to_html(md_text, slug):
    # drop the H1, the metadata table and the top flag line; the page hero owns them
    md_text = re.sub(r"^# .+\n", "", md_text, count=1, flags=re.M)
    md_text = re.sub(
        r"^\|\s*Player\s*\|\s*Team\s*\|\s*Division\s*\|\s*Category\s*\|\n\|[-| :]+\|\n\|[^\n]+\|\n",
        "",
        md_text,
        count=1,
        flags=re.M,
    )
    md_text = re.sub(r"^\*\*Flag:\*\*\s*`[^`]+`\s*\n", "", md_text, count=1, flags=re.M)
    md_text = re.sub(r"^\s*---\s*\n", "", md_text, count=1)

    blocks = []

    def fence_sub(m):
        blocks.append((m.group(1), m.group(2)))
        return f"\n\nZCODEBLOCK{len(blocks) - 1}Z\n\n"

    md_text = FENCE_RE.sub(fence_sub, md_text)

    html_text = markdown.markdown(
        md_text,
        extensions=["extra", "toc", "sane_lists"],
        extension_configs={"toc": {"permalink": False}},
    )
    for i, (lang, code) in enumerate(blocks):
        html_text = html_text.replace(f"<p>ZCODEBLOCK{i}Z</p>", render_code(lang, code))

    soup = BeautifulSoup(html_text, "html.parser")

    # no horizontal rules: section headings already carry a top hairline
    for hr in soup.find_all("hr"):
        hr.decompose()

    # tables get a horizontal scroll shell
    for tbl in soup.find_all("table"):
        wrap = soup.new_tag("div", attrs={"class": "table-wrap"})
        tbl.wrap(wrap)

    # images: optimised webp, responsive srcset, figure wrapper
    for img in soup.find_all("img"):
        src = img.get("src", "")
        info = optimize_image(slug, src)
        img["src"] = info["url"]
        if info["small"]:
            img["srcset"] = f"{info['small']} {info['sw']}w, {info['url']} {info['w']}w"
            img["sizes"] = "(max-width: 860px) calc(100vw - 40px), 760px"
        img["width"] = str(info["w"])
        img["height"] = str(info["h"])
        img["loading"] = "lazy"
        img["decoding"] = "async"
        p = img.parent
        if p and p.name == "p" and len(p.get_text(strip=True)) == 0:
            fig = soup.new_tag("figure", attrs={"class": "shot"})
            p.replace_with(fig)
            fig.append(img.extract())

    # external links open in a new tab
    for a in soup.find_all("a", href=True):
        if a["href"].startswith("http"):
            a["target"] = "_blank"
            a["rel"] = "noopener noreferrer"

    # the closing Flag section: code block -> spoiler, solver paragraph -> file note
    for h2 in soup.find_all("h2"):
        if re.match(r"^\d+\.\s*Flag\s*$", h2.get_text(strip=True)):
            sib = h2.find_next_sibling()
            while sib is not None and sib.name != "h2":
                nxt = sib.find_next_sibling()
                classes = sib.get("class") or []
                if sib.name == "div" and "code-block" in classes:
                    flag_text = sib.find("pre").get_text().strip()
                    new = BeautifulSoup(f'<div class="flag-end">{flag_spoiler(flag_text)}</div>', "html.parser").find("div")
                    sib.replace_with(new)
                elif sib.name == "p" and (
                    sib.get_text(strip=True).startswith("Solver:") or sib.get_text(strip=True).startswith("No solver")
                ):
                    sib["class"] = ["file-note"]
                sib = nxt
            break

    # the closing Notes section gets its own panel
    for h2 in soup.find_all("h2"):
        if "Notes / what I learned" in h2.get_text():
            box = soup.new_tag("div", attrs={"class": "notes-block"})
            h2.insert_before(box)
            node = h2
            while node is not None and (node is h2 or node.name != "h2"):
                nxt = node.find_next_sibling()
                box.append(node.extract())
                node = nxt
            break

    toc = []
    for h in soup.find_all(["h2", "h3"]):
        if not h.get("id"):
            h["id"] = re.sub(r"[^a-z0-9]+", "-", h.get_text().lower()).strip("-")
        toc.append((h.name, h["id"], h.get_text(" ", strip=True)))

    return str(soup), toc


# ------------------------------------------------------------------- shared

def toc_html(toc, mobile=False):
    items = []
    for tag, hid, label in toc:
        items.append(f'<li class="toc-{tag}"><a href="#{hid}">{esc(label)}</a></li>')
    if mobile:
        return (
            '<details class="toc-mobile"><summary>On this page'
            + ICON["chevron"]
            + "</summary><ol>"
            + "".join(items)
            + "</ol></details>"
        )
    return (
        '<aside class="toc" aria-label="On this page"><p class="toc-title">On this page</p><ol>'
        + "".join(items)
        + "</ol></aside>"
    )


# ------------------------------------------------------------------ home page

def build_home():
    solved_pts = sum(c["points"] for c in CHALLENGES if c["solved"])
    assert solved_pts == EV["points"], f"points mismatch: {solved_pts}"

    # board: grouped by category, in the order the CTF listed them
    cats_html = []
    for cat in DATA["categories"]:
        cs = [c for c in CHALLENGES if c["category"] == cat["slug"]]
        solved_n = sum(1 for c in cs if c["solved"])
        total_n = len(cs)
        pct = round(solved_n / total_n * 100) if total_n else 0
        cards = []
        for c in cs:
            tag = f'<span class="tag tag-{cat["slug"]}">{esc(cat["name"])}</span>'
            if c["solved"]:
                href = f'/writeups/{c["slug"]}/'
                cards.append(
                    f'<a class="card is-solved" data-cat="{cat["slug"]}" href="{href}">'
                    f'<div class="card-top">{tag}<span class="badge-solved">{ICON["check"]} Solved</span></div>'
                    f'<h4>{esc(c["name"])}</h4>'
                    f'<p class="card-hook">{esc(c["hook"])}</p>'
                    f'<div class="card-foot"><span class="pts"><b>{c["points"]}</b><span>points</span></span>'
                    f'<span class="card-solves">{c["solves"]} solves</span>'
                    f'<span class="card-go" aria-hidden="true">{ICON["arrow-ur"]}</span></div>'
                    "</a>"
                )
            else:
                cards.append(
                    f'<article class="card is-locked" data-cat="{cat["slug"]}">'
                    f'<div class="card-top">{tag}<span class="badge-locked">Not collected</span></div>'
                    f'<h4>{esc(c["name"])}</h4>'
                    f'<div class="card-foot"><span class="pts"><b>{c["points"]}</b><span>points</span></span>'
                    f'<span class="card-solves">{c["solves"]} solves</span></div>'
                    "</article>"
                )
        cats_html.append(
            f'<section class="cat" data-cat="{cat["slug"]}" data-name="{esc(cat["name"])}" data-solved="{solved_n}" data-total="{total_n}">'
            f'<header class="cat-head"><h3 class="cat-name">{esc(cat["name"])} <span class="rank">#{cat["rank"]}</span></h3>'
            f'<div class="cat-progress"><span>{solved_n} of {total_n} collected</span><div class="bar" aria-hidden="true"><i style="--p:{pct}%"></i></div></div></header>'
            f'<div class="cards">{"".join(cards)}</div>'
            "</section>"
        )

    chips = (
        f'<button class="chip is-on" type="button" data-mode="solved" aria-pressed="true">Solved <span class="n">{EV["solved"]}</span></button>'
        f'<button class="chip" type="button" data-mode="all" aria-pressed="false">Full board <span class="n">{EV["total"]}</span></button>'
        '<span class="filter-sep" aria-hidden="true"></span>'
        + "".join(
            f'<button class="chip" type="button" data-cat="{c["slug"]}" aria-pressed="false">{esc(c["name"])}</button>'
            for c in DATA["categories"]
        )
    )

    # receipt, newest first
    rows = []
    for c in RECEIPT:
        rows.append(
            f'<a class="r-row" href="/writeups/{c["slug"]}/">'
            f'<span class="r-top"><span class="r-name">{esc(c["name"])}</span><span class="r-leader" aria-hidden="true"></span><span class="r-pts">{c["points"]}</span></span>'
            f'<span class="r-meta">{esc(CAT_LABEL[c["category"]])} · {fmt_receipt(c["solved_at"])}</span>'
            "</a>"
        )
    scallops = "".join(['a10 10 0 0 1 -20 0 ' for _ in range(30)])
    receipt_edge = (
        '<svg class="receipt-edge" viewBox="0 0 600 12" preserveAspectRatio="none" aria-hidden="true">'
        f'<path d="M0 0 H600 V2 {scallops}Z" fill="#f3eee3"/></svg>'
    )

    # points by category
    cat_pts = []
    for cat in DATA["categories"]:
        cs = [c for c in CHALLENGES if c["category"] == cat["slug"] and c["solved"]]
        cat_pts.append((cat, len(cs), sum(c["points"] for c in cs)))
    max_pts = max(p for _, _, p in cat_pts)
    genre_rows = []
    for cat, n, pts in sorted(cat_pts, key=lambda x: -x[2]):
        pct = round(pts / max_pts * 100) if max_pts else 0
        meta = f"{n} solved · {pts:,} pts" if n else "none collected"
        genre_rows.append(
            f'<li class="genre" data-cat="{cat["slug"]}"><span class="genre-name">{esc(cat["name"])}</span>'
            f'<span class="bar" aria-hidden="true"><i style="--p:{pct}%"></i></span><span class="genre-meta">{meta}</span></li>'
        )

    desc = (
        f"BackdoorCTF 2026 write-ups by zham: {EV['solved']} of {EV['total']} challenges solved solo, "
        f"{EV['points']:,} points, {EV['rank']}rd of {EV['teams']} teams. Pwn, web, reverse, crypto and misc, step by step."
    )
    html_out = head(
        "BackdoorCTF 2026 write-ups · zham",
        desc,
        f"{SITE}/",
        f"{SITE}/assets/og/home.jpg",
        "page-home",
    )
    html_out += topbar("board")
    html_out += f"""<main id="main">
<section class="hero">
  <div class="hero-inner">
    <h1>Open doors.</h1>
    <p class="lede">BackdoorCTF 2026, solved solo. <strong>{EV['solved']} of {EV['total']}</strong> challenges, <strong>{EV['points']:,} points</strong>, <strong>{EV['rank']}rd of {EV['teams']} teams</strong>. Every flag has the full solve behind it.</p>
    <div class="hero-actions">
      <a class="btn btn-primary" href="#board">Read the solves {ICON['arrow-r']}</a>
      <a class="btn btn-ghost" href="{REPO}" target="_blank" rel="noopener">{ICON['github']} Source on GitHub</a>
    </div>
    <p class="hero-meta">Solo entry · Open division · {EV['dates']}</p>
  </div>
</section>

<div class="wrap">
  <section class="stats" aria-label="Results">
    <div class="stat stat-rank"><span class="stat-num">{EV['rank']}rd</span><span class="stat-label">of {EV['teams']} teams on the board</span></div>
    <div class="stat stat-points"><span class="stat-num">{EV['points']:,}</span><span class="stat-label">points from {EV['solved']} solves</span></div>
    <div class="stat stat-solved"><span class="stat-num">{EV['solved']} <span style="color:var(--muted);font-weight:500;font-size:.58em">/ {EV['total']}</span></span><span class="stat-label">challenges solved</span></div>
    <div class="stat"><span class="stat-num">{EV['hit_rate']}%</span><span class="stat-label">hit rate, {EV['solved']} of {EV['attempts']} flag tries</span></div>
  </section>
</div>

<section class="section wrap" id="board">
  <div class="section-head">
    <h2>The board</h2>
    <p>Listed the way the CTF listed it, category by category. Solved cards open the write-up; the ones that stayed closed are still here, in the dark.</p>
  </div>
  <div class="board-bar">
    <div class="filters" role="group" aria-label="Filter challenges">{chips}</div>
    <p class="board-count" id="board-count" aria-live="polite">{EV['solved']} of {EV['total']} collected</p>
  </div>
  <div class="board-grid" id="board-grid" data-mode="solved" data-cat="all">
    {''.join(cats_html)}
  </div>
  <p class="board-empty" id="board-empty">Nothing collected in this corner yet. Switch to the full board to see what was there.</p>
</section>

<section class="section wrap receipt-section" id="receipt">
  <div class="receipt-grid">
    <div>
      <div class="receipt">
        <div class="receipt-head"><h2>Solve receipt</h2><p>zham · BackdoorCTF 2026</p></div>
        <div class="receipt-rule"></div>
        {''.join(rows)}
        <div class="receipt-rule" style="margin-top:10px"></div>
        <div class="r-total"><span>Total</span><span>{EV['points']:,}</span></div>
        <p class="r-foot">{EV['solved']} of {EV['total']} challenges · {EV['rank']}rd of {EV['teams']} teams · solo entry</p>
      </div>
      {receipt_edge}
    </div>
    <div class="receipt-aside">
      <h2>Fifteen lines, one sitting.</h2>
      <p>Welcome went in at 8:01 PM, a minute after the opening announcement. Clearloom closed the run at 7:19 PM the next day, and the receipt adds up to {EV['points']:,}. Pwn was a clean sweep, four of four. Crypto was the one that got away: Chainvote was the only solve out of six.</p>
      <ul class="genres" aria-label="Points by category">{''.join(genre_rows)}</ul>
      <a class="btn btn-ghost" href="#board" data-show-all>See the full board {ICON['arrow-r']}</a>
    </div>
  </div>
</section>

<section class="about wrap" id="about">
  <div class="about-grid">
    <div>
      <h2>Fifteen solves, written down properly.</h2>
      <p>Every write-up starts with the challenge as it was handed out, then the path that actually worked: the commands, the output, the screenshots and the dead ends. If a step took three wrong turns, the write-up says so.</p>
      <p>I played BackdoorCTF 2026 solo in the Open division as zham. The flags are real, the receipt is the profile's own solve list, and the solver for each challenge lives in the repository next to the notes it came from.</p>
    </div>
    <ul class="about-list">
      <li><b>The challenge</b><span>Description, handout, endpoint, and the final points and solve count as they stood when the board closed.</span></li>
      <li><b>The solve</b><span>Numbered sections that follow the actual path, with terminal screenshots and analysis figures generated from the real artifacts.</span></li>
      <li><b>The files</b><span><code>solve.py</code>, helper scripts, <code>notes.md</code> and the markdown source for all {EV['solved']} are in the repository.</span></li>
    </ul>
  </div>
</section>

<section class="cta-band">
  <div class="wrap cta-inner">
    <div>
      <h2>Read one, then do the next one yourself.</h2>
      <p>All {EV['solved']} write-ups, the solvers and the raw notes are open source.</p>
    </div>
    <div class="cta-actions">
      <a class="btn btn-primary" href="{REPO}" target="_blank" rel="noopener">{ICON['github']} Browse the repo</a>
      <a class="btn btn-ghost" href="{PORTFOLIO}" target="_blank" rel="noopener">More write-ups</a>
    </div>
  </div>
</section>
</main>
{footer()}
</body>
</html>
"""
    open(os.path.join(ROOT, "index.html"), "w", encoding="utf-8", newline="\n").write(html_out)


# -------------------------------------------------------------- write-up page

def build_writeup(idx, ch):
    slug = ch["slug"]
    cat = CATS[ch["category"]]
    md_text = open(os.path.join(ROOT, "writeups", slug, "writeup.md"), encoding="utf-8").read()
    m = re.search(r"\*\*Flag:\*\*\s*`([^`]+)`", md_text)
    if not m:
        raise ValueError(f"no flag in {slug}")
    flag = m.group(1)
    body, toc = md_to_html(md_text, slug)

    words = len(re.sub(r"<[^>]+>", " ", body).split())
    read_min = max(1, round(words / 220))

    # solver files in the repo
    solve_dir = os.path.join(ROOT, "solve", slug)
    scripts = sorted(f for f in os.listdir(solve_dir)) if os.path.isdir(solve_dir) else []
    file_links = []
    if "solve.py" in scripts:
        file_links.append(
            f'<a class="file-link" href="{REPO}/blob/main/solve/{slug}/solve.py" target="_blank" rel="noopener">{ICON["doc"]} solve.py</a>'
        )
        others = [s for s in scripts if s != "solve.py"]
        if others:
            file_links.append(
                f'<a class="file-link" href="{REPO}/tree/main/solve/{slug}" target="_blank" rel="noopener">{ICON["doc"]} {len(others)} helper script{"s" if len(others) != 1 else ""}</a>'
            )
    file_links.append(
        f'<a class="file-link" href="{REPO}/blob/main/writeups/{slug}/notes.md" target="_blank" rel="noopener">{ICON["doc"]} notes.md</a>'
    )
    file_links.append(
        f'<a class="file-link" href="{REPO}/blob/main/writeups/{slug}/writeup.md" target="_blank" rel="noopener">{ICON["doc"]} markdown source</a>'
    )

    # prev / next in receipt order (newest first): older sits on the left, newer on the right
    older = RECEIPT[idx + 1] if idx + 1 < len(RECEIPT) else None
    newer = RECEIPT[idx - 1] if idx - 1 >= 0 else None
    nav_cards = []
    if older:
        nav_cards.append(
            f'<a class="next-card" data-cat="{older["category"]}" href="/writeups/{older["slug"]}/">'
            f'<span class="next-dir">Older solve</span><span class="next-title">{esc(older["name"])}</span>'
            f'<span class="next-meta">{esc(CAT_LABEL[older["category"]])} · {older["points"]} pts</span></a>'
        )
    if newer:
        nav_cards.append(
            f'<a class="next-card is-next" data-cat="{newer["category"]}" href="/writeups/{newer["slug"]}/">'
            f'<span class="next-dir">Newer solve</span><span class="next-title">{esc(newer["name"])}</span>'
            f'<span class="next-meta">{esc(CAT_LABEL[newer["category"]])} · {newer["points"]} pts</span></a>'
        )

    title = f'{ch["name"]} · BackdoorCTF 2026 write-up · zham'
    desc = f'{ch["hook"]} {cat["name"]}, {ch["points"]} pts, {ch["solves"]} solves at BackdoorCTF 2026.'
    canonical = f"{SITE}/writeups/{slug}/"
    og = f"{SITE}/assets/og/{slug}.jpg"

    out = head(title, desc, canonical, og, f"page-writeup c-{cat['slug']}", "article", '<link rel="stylesheet" href="/assets/code.css">\n')
    out += topbar("")
    out += f"""<main id="main">
<div class="wu-top">
  <div class="wrap">
    <header class="wu-hero c-{cat['slug']}">
      <a class="crumb" href="/#board">{ICON['arrow-l']} All write-ups</a>
      <div class="wu-tags">
        <span class="tag tag-{cat['slug']}">{esc(cat['name'])}</span>
        <span class="wu-pts">{ch['points']} pts</span>
        <span class="wu-solves">{ch['solves']} solves</span>
        <span class="wu-date">{fmt_short(ch['solved_at'])}</span>
      </div>
      <h1>{esc(ch['name'])}</h1>
      <p class="wu-hook">{esc(ch['hook'])}</p>
      {flag_spoiler(flag)}
    </header>
  </div>
</div>

<div class="wrap">
  <div class="wu-layout">
    {toc_html(toc)}
    <div>
      {toc_html(toc, mobile=True)}
      <article class="prose">
{body}
      </article>
      <div class="wu-files"><span class="wu-files-label">Solver and sources</span>{''.join(file_links)}</div>
      <nav class="wu-next" aria-label="More write-ups">{''.join(nav_cards)}</nav>
    </div>
  </div>
</div>
</main>
{footer()}
<dialog id="lightbox" class="lightbox" aria-label="Image viewer">
  <div class="lightbox-inner">
    <button class="lb-close" type="button" aria-label="Close image viewer">×</button>
    <img src="data:image/gif;base64,R0lGODlhAQABAAAAACH5BAEKAAEALAAAAAABAAEAAAICTAEAOw==" alt="">
  </div>
</dialog>
</body>
</html>
"""
    d = os.path.join(ROOT, "writeups", slug)
    os.makedirs(d, exist_ok=True)
    open(os.path.join(d, "index.html"), "w", encoding="utf-8", newline="\n").write(out)


# ---------------------------------------------------------------- extras

def build_extras():
    # 404
    html_out = head(
        "404 · BackdoorCTF 2026 write-ups",
        "This door does not open.",
        f"{SITE}/404.html",
        f"{SITE}/assets/og/home.jpg",
        "page-home",
    )
    html_out += topbar("")
    html_out += f"""<main id="main">
<section class="hero">
  <div class="hero-inner">
    <h1>404</h1>
    <p class="lede">This door does not open. The write-ups are back on the board.</p>
    <div class="hero-actions"><a class="btn btn-primary" href="/">Back to the board {ICON['arrow-r']}</a></div>
  </div>
</section>
</main>
{footer()}
</body>
</html>
"""
    open(os.path.join(ROOT, "404.html"), "w", encoding="utf-8", newline="\n").write(html_out)

    # /writeups/ lands on the board
    os.makedirs(os.path.join(ROOT, "writeups"), exist_ok=True)
    open(os.path.join(ROOT, "writeups", "index.html"), "w", encoding="utf-8", newline="\n").write(
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta http-equiv="refresh" content="0; url=/#board">'
        '<link rel="canonical" href="/#board"><title>Write-ups · BackdoorCTF 2026</title></head>'
        '<body><p><a href="/#board">All write-ups</a></p></body></html>\n'
    )

    # sitemap
    urls = [(f"{SITE}/", "1.0")]
    for c in WRITTEN:
        urls.append((f"{SITE}/writeups/{c['slug']}/", "0.8"))
    sm = ['<?xml version="1.0" encoding="UTF-8"?>', '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">']
    for loc, pri in urls:
        sm.append(f"  <url><loc>{loc}</loc><priority>{pri}</priority></url>")
    sm.append("</urlset>")
    open(os.path.join(ROOT, "sitemap.xml"), "w", encoding="utf-8", newline="\n").write("\n".join(sm) + "\n")

    open(os.path.join(ROOT, "robots.txt"), "w", encoding="utf-8", newline="\n").write(
        f"User-agent: *\nAllow: /\n\nSitemap: {SITE}/sitemap.xml\n"
    )

    # Cloudflare Pages headers
    open(os.path.join(ROOT, "_headers"), "w", encoding="utf-8", newline="\n").write(
        "/*\n"
        "  X-Content-Type-Options: nosniff\n"
        "  X-Frame-Options: DENY\n"
        "  Referrer-Policy: strict-origin-when-cross-origin\n"
        "  Permissions-Policy: camera=(), microphone=(), geolocation=()\n"
        "  Content-Security-Policy: default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\n"
        "  Cache-Control: public, max-age=0, must-revalidate\n"
        "\n"
        "/assets/*\n"
        "  Cache-Control: public, max-age=86400\n"
    )

    # pygments styles for the code blocks
    fmt = HtmlFormatter(style="one-dark")
    css_lines = fmt.get_style_defs(".code-block").splitlines()
    kept = []
    for ln in css_lines:
        # keep only rules scoped to the code block; the bare pre/td rules are noise here
        if not ln.startswith(".code-block"):
            continue
        if ln.startswith(".code-block {"):
            # darker ground than one-dark's #282C34 so comments and names clear AA
            ln = ".code-block { background: #0a0a0d; color: #d9d4ca }"
        ln = ln.replace("#7F848E", "#949ba8").replace("#5C6370", "#949ba8")
        kept.append(ln)
    open(os.path.join(ROOT, "assets", "code.css"), "w", encoding="utf-8", newline="\n").write(
        "/* generated by scripts/build.py from pygments one-dark, scoped and contrast-tuned */\n" + "\n".join(kept) + "\n"
    )

    # favicon
    open(os.path.join(ROOT, "assets", "favicon.svg"), "w", encoding="utf-8", newline="\n").write(
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'
        '<rect width="32" height="32" rx="9" fill="#151519"/>'
        '<path d="M10 24V13.5a6 6 0 0 1 12 0V24" fill="none" stroke="#ff8577" stroke-width="2.6" stroke-linecap="round"/>'
        '<circle cx="16" cy="17" r="2.1" fill="#f5f1e8"/>'
        '<rect x="15" y="18.2" width="2" height="4" rx="1" fill="#f5f1e8"/></svg>\n'
    )



def build_readme():
    rows = []
    for cat in DATA["categories"]:
        cs = [c for c in CHALLENGES if c["category"] == cat["slug"]]
        for c in cs:
            status = "solved" if c["solved"] else "not collected"
            wu = f"[{c['name']}](https://backdoorctf-2026-writeups.pages.dev/writeups/{c['slug']}/)" if c["writeup"] else c["name"]
            solver = f"[solve/{c['slug']}](solve/{c['slug']})" if c["writeup"] and os.path.isdir(os.path.join(ROOT, "solve", c["slug"])) and os.listdir(os.path.join(ROOT, "solve", c["slug"])) else "none" if c["writeup"] else "-"
            rows.append(f"| {cat['name']} | {wu} | {c['points']} | {c['solves']} | {status} | {solver} |")
    table = "\n".join(rows)
    solved_rows = []
    for c in RECEIPT:
        solved_rows.append(f"| {c['name']} | {CAT_LABEL[c['category']]} | {c['points']} | {fmt_receipt(c['solved_at'])} | [write-up](https://backdoorctf-2026-writeups.pages.dev/writeups/{c['slug']}/) |")
    solved_table = "\n".join(solved_rows)
    md = f"""# BackdoorCTF 2026 Write-ups

Solo entry at **BackdoorCTF 2026** in the Open division, playing as **zham** (team 0xZen).  
**15 of 30 challenges solved, 4,630 points, 153rd of 900+ teams.** All 15 solves are written up here with the challenge, the path that worked, terminal screenshots, analysis figures and the solver scripts.

Live site: **https://backdoorctf-2026-writeups.pages.dev**

## Results

| | |
|---|---|
| Rank | {EV['rank']}rd of {EV['teams']} teams |
| Points | {EV['points']:,} |
| Solved | {EV['solved']} of {EV['total']} challenges |
| Hit rate | {EV['hit_rate']}% ({EV['solved']} correct flags out of {EV['attempts']} tries) |
| Division | {EV['division']} |
| Player | zham ({EV['team']}) |
| Dates | {EV['dates']} |

Points and solve counts are the final board values; the solve receipt adds up to {EV['points']:,}. Some write-ups quote the points as they stood when the challenge was solved, because dynamic scoring moved them during the event.

## The receipt

Newest solve first, exactly as the profile's solve receipt printed it.

| Challenge | Category | Points | Solved at | Write-up |
|---|---|---|---|---|
{solved_table}
| **Total** | | **{EV['points']:,}** | | **{EV['solved']} write-ups** |

## Every challenge on the board

All 30 challenges as the CTF listed them, with final points, final solve counts, and whether I collected them.

| Category | Challenge | Points | Solves | Status | Solver |
|---|---|---|---|---|---|
{table}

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
assets/                     built CSS, JS, self-hosted fonts, WebP images, OG cards
```

## Write-ups

{chr(10).join(f"- [{c['name']}](https://backdoorctf-2026-writeups.pages.dev/writeups/{c['slug']}/) — {CAT_LABEL[c['category']]}, {c['points']} pts. {c['hook']}" for c in RECEIPT)}

## Build it yourself

```bash
python -m pip install -r scripts/requirements.txt
python scripts/make_art.py     # optional: regenerate ribbons and OG cards
python scripts/build.py        # rebuild index.html, the 15 pages, sitemap, headers
```

`build.py` reads `data/challenges.json` and `writeups/<slug>/writeup.md`, converts the markdown, optimises every screenshot to WebP (with a 720px variant for phones), and writes the static pages. No JavaScript framework, no client-side markdown parser.

## Deploy

Cloudflare Pages, static, no build step:

- Framework preset: **None**
- Build command: *(leave empty)*
- Build output directory: **/**
- Production branch: **main**

Every push to `main` redeploys. `_headers` sets a CSP and cache policy, `404.html` is picked up automatically, and `sitemap.xml` / `robots.txt` are generated.

## Design notes

The site borrows BackdoorCTF's own language rather than a generic template: a near-black ground, one coral signal, prismatic light ribbons, a pill nav, category-coloured glass cards, a cream solve receipt with a scalloped edge, and progress bars per category. Type is Outfit for display, Schibsted Grotesk for body and JetBrains Mono for labels, all self-hosted. The ribbons and OG cards are drawn from scratch by `scripts/make_art.py`. Every page passes the [Impeccable](https://github.com/pbakaus/impeccable) detector with zero anti-patterns.

## Credits

Challenge names, points and solve counts belong to BackdoorCTF 2026 and its authors. The write-ups, solvers and notes are mine.

## License

MIT. See [LICENSE](LICENSE).
"""
    open(os.path.join(ROOT, "README.md"), "w", encoding="utf-8", newline="\n").write(md)


def main():
    build_home()
    for i, ch in enumerate(RECEIPT):
        build_writeup(i, ch)
    build_extras()
    build_readme()
    print(f"built home + {len(RECEIPT)} write-ups")


if __name__ == "__main__":
    main()
