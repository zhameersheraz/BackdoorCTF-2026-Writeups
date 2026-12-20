"""Deploy the built site to Cloudflare Pages from a filtered staging folder.

Pages has no ignore file for direct folder uploads, so the repo root would
ship the original PNGs, the TTF sources and the markdown along with the
site. This copies only what the browser actually requests into .deploy/ and
hands that to wrangler.

Usage: python scripts/deploy.py
"""

import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
STAGE = os.path.join(ROOT, ".deploy")
PROJECT = "backdoorctf-2026-writeups"

ROOT_FILES = ["index.html", "404.html", "robots.txt", "sitemap.xml", "_headers"]
WRANGLER_CANDIDATES = [
    os.path.join(os.path.dirname(ROOT), "portfolio", "node_modules", ".bin", "wrangler.cmd"),
    os.path.join(os.path.dirname(ROOT), "portfolio", "node_modules", ".bin", "wrangler"),
]


def main():
    if not os.path.exists(os.path.join(ROOT, "index.html")):
        sys.exit("run `python scripts/build.py` first")

    if os.path.isdir(STAGE):
        shutil.rmtree(STAGE)
    os.makedirs(STAGE)

    n = 0
    for f in ROOT_FILES:
        shutil.copy2(os.path.join(ROOT, f), os.path.join(STAGE, f))
        n += 1

    # assets: css, js, fonts, og cards, webp shots, mark and favicons
    shutil.copytree(os.path.join(ROOT, "assets"), os.path.join(STAGE, "assets"))
    n += sum(len(files) for _, _, files in os.walk(os.path.join(STAGE, "assets")))

    # write-up pages only; the markdown and solvers live on GitHub
    wu = os.path.join(ROOT, "writeups")
    for slug in sorted(os.listdir(wu)):
        idx = os.path.join(wu, slug, "index.html")
        if os.path.isfile(idx):
            os.makedirs(os.path.join(STAGE, "writeups", slug), exist_ok=True)
            shutil.copy2(idx, os.path.join(STAGE, "writeups", slug, "index.html"))
            n += 1

    print(f"staged {n} files in .deploy")

    wrangler = next((w for w in WRANGLER_CANDIDATES if os.path.exists(w)), None)
    cmd = [wrangler] if wrangler else ["npx", "wrangler"]
    cmd += ["pages", "deploy", STAGE, "--project-name", PROJECT, "--branch", "main"]
    raise SystemExit(subprocess.call(cmd, cwd=ROOT))


if __name__ == "__main__":
    main()
