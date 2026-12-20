#!/usr/bin/env python3
"""Generates the raster art the site needs: aurora ribbons and OG cards.

Everything is drawn from scratch with Pillow. Run from the repo root:

    python scripts/make_art.py

Outputs:
    assets/aurora-hero.webp   1600x900, dark ground + two prismatic ribbons
    assets/aurora-band.webp   1600x420, dark ground + one ribbon (write-up header)
    assets/og/home.jpg        1200x630 share card for the index
    assets/og/<slug>.jpg      1200x630 share card per write-up
"""
import json
import math
import os
import random

from PIL import Image, ImageDraw, ImageFilter, ImageFont

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BG = (15, 15, 17)
FONTS = os.path.join(ROOT, "scripts", ".fonts")


# ---------------------------------------------------------------- fonts

def font(name, size, weight=400):
    path = os.path.join(FONTS, f"{name}.ttf")
    f = ImageFont.truetype(path, size)
    try:
        axes = f.get_variation_axes()
        vals = []
        for a in axes:
            n = a["name"].decode() if isinstance(a["name"], bytes) else a["name"]
            if n == "Weight":
                vals.append(weight)
            elif n == "Width":
                vals.append(100)
            else:
                vals.append(a["default"])
        f.set_variation_by_axes(vals)
    except Exception:
        pass
    return f


# ---------------------------------------------------------------- ribbons

def cubic(p0, p1, p2, p3):
    def fn(t):
        u = 1 - t
        x = u**3 * p0[0] + 3 * u * u * t * p1[0] + 3 * u * t * t * p2[0] + t**3 * p3[0]
        y = u**3 * p0[1] + 3 * u * u * t * p1[1] + 3 * u * t * t * p2[1] + t**3 * p3[1]
        return x, y
    return fn


def lerp_color(stops, t):
    """stops: list of (pos, (r,g,b)). Returns (r,g,b) at t."""
    if t <= stops[0][0]:
        return stops[0][1]
    for (pa, ca), (pb, cb) in zip(stops, stops[1:]):
        if pa <= t <= pb:
            k = (t - pa) / max(1e-9, pb - pa)
            return tuple(int(ca[i] + (cb[i] - ca[i]) * k) for i in range(3))
    return stops[-1][1]


def draw_strip(layer, curve, width, stops, alpha=1.0, shift=0.0, fade=0.16, steps=260):
    """Draws a variable-colour strip along a curve into an RGBA layer."""
    d = ImageDraw.Draw(layer)
    pts = []
    for i in range(steps + 1):
        t = i / steps
        x, y = curve(t)
        x2, y2 = curve(min(1.0, t + 0.004))
        x1, y1 = curve(max(0.0, t - 0.004))
        tx, ty = x2 - x1, y2 - y1
        ln = math.hypot(tx, ty) or 1.0
        nx, ny = -ty / ln, tx / ln
        pts.append((x + nx * shift, y + ny * shift, nx, ny, t))
    for i in range(steps):
        x0, y0, nx0, ny0, t0 = pts[i]
        x1, y1, nx1, ny1, t1 = pts[i + 1]
        # taper at both ends so the ribbon fades off-canvas rather than stopping
        k = 1.0
        if fade > 0:
            k = min(1.0, t0 / fade, (1 - t0) / fade)
        w = width * (0.55 + 0.45 * k)
        col = lerp_color(stops, t0)
        a = int(255 * alpha * (k ** 0.8))
        quad = [
            (x0 + nx0 * w / 2, y0 + ny0 * w / 2),
            (x0 - nx0 * w / 2, y0 - ny0 * w / 2),
            (x1 - nx1 * w / 2, y1 - ny1 * w / 2),
            (x1 + nx1 * w / 2, y1 + ny1 * w / 2),
        ]
        d.polygon(quad, fill=col + (a,))


def add_layer(base, layer, blur=0.0, gain=1.0):
    if blur:
        layer = layer.filter(ImageFilter.GaussianBlur(blur))
    # screen blend onto the RGB base: light adds, never muddies
    if gain != 1.0:
        r, g, b, a = layer.split()
        a = a.point(lambda v: min(255, int(v * gain)))
        layer = Image.merge("RGBA", (r, g, b, a))
    black = Image.new("RGB", base.size, (0, 0, 0))
    black.paste(layer, (0, 0), layer)
    from PIL import ImageChops
    out = ImageChops.screen(base, black)
    base.paste(out)


def ribbon(base, curve, scale=1.0, intensity=1.0):
    W, H = base.size

    def L():
        return Image.new("RGBA", (W, H), (0, 0, 0, 0))

    # 1. broad blue/teal halo
    lay = L()
    draw_strip(lay, curve, 190 * scale, [(0, (24, 64, 190)), (0.3, (40, 140, 235)), (0.55, (48, 170, 230)),
                                         (0.78, (70, 150, 225)), (1, (35, 80, 200))], alpha=0.62 * intensity, fade=0.2)
    add_layer(base, lay, blur=46 * scale)

    # 2. amber and coral edge wash, pushed to one side of the band
    lay = L()
    draw_strip(lay, curve, 120 * scale, [(0, (255, 110, 70)), (0.25, (255, 160, 90)), (0.5, (210, 200, 110)),
                                         (0.75, (255, 150, 90)), (1, (255, 95, 80))], alpha=0.6 * intensity, shift=46 * scale, fade=0.22)
    add_layer(base, lay, blur=30 * scale)

    # 2b. green and amber prismatic band between the halo and the cyan core
    lay = L()
    draw_strip(lay, curve, 58 * scale, [(0, (120, 220, 170)), (0.3, (170, 225, 130)), (0.55, (225, 215, 120)),
                                        (0.8, (255, 180, 110)), (1, (255, 140, 95))], alpha=0.42 * intensity, shift=20 * scale, fade=0.22)
    add_layer(base, lay, blur=13 * scale)

    # 3. cyan core
    lay = L()
    draw_strip(lay, curve, 78 * scale, [(0, (45, 160, 255)), (0.25, (80, 205, 255)), (0.5, (150, 236, 255)),
                                        (0.75, (95, 200, 255)), (1, (50, 150, 245))], alpha=0.92 * intensity, shift=-8 * scale, fade=0.2)
    add_layer(base, lay, blur=18 * scale)

    # 4. near-white core line
    lay = L()
    draw_strip(lay, curve, 24 * scale, [(0, (210, 245, 255)), (0.5, (255, 255, 255)), (1, (255, 238, 220))],
               alpha=0.95 * intensity, shift=-4 * scale, fade=0.22)
    add_layer(base, lay, blur=7 * scale)

    # 5. thin warm filament on the outer edge
    lay = L()
    draw_strip(lay, curve, 9 * scale, [(0, (255, 130, 90)), (0.5, (255, 190, 120)), (1, (255, 120, 95))],
               alpha=0.85 * intensity, shift=86 * scale, fade=0.24)
    add_layer(base, lay, blur=4 * scale)

    # 6. thin deep-blue filament on the inner edge
    lay = L()
    draw_strip(lay, curve, 12 * scale, [(0, (40, 90, 235)), (0.5, (60, 140, 255)), (1, (45, 80, 220))],
               alpha=0.8 * intensity, shift=-78 * scale, fade=0.24)
    add_layer(base, lay, blur=6 * scale)


def grain(img, amount=5):
    """A little noise keeps the dark gradients from banding."""
    rnd = random.Random(7)
    px = img.load()
    W, H = img.size
    for y in range(0, H, 2):
        for x in range(0, W, 2):
            n = rnd.randint(-amount, amount)
            r, g, b = px[x, y]
            px[x, y] = (max(0, min(255, r + n)), max(0, min(255, g + n)), max(0, min(255, b + n)))
    return img


def make_aurora():
    # hero: 1600x900. one continuous ribbon across the top and one across the
    # bottom, centre left dark so the headline sits on plain ground.
    hero = Image.new("RGB", (1600, 900), BG)
    ribbon(hero, cubic((-140, 220), (420, 0), (1040, 70), (1740, 150)), scale=1.0, intensity=1.0)
    ribbon(hero, cubic((-160, 800), (420, 910), (1000, 700), (1740, 500)), scale=0.95, intensity=0.95)
    grain(hero)
    hero.save(os.path.join(ROOT, "assets", "aurora-hero.webp"), quality=88, method=6)

    # band: 1600x300, a ribbon across the top that fades into the page ground
    # so text can sit underneath it without losing contrast.
    band = Image.new("RGB", (1600, 300), BG)
    ribbon(band, cubic((-140, 160), (360, 10), (1020, 10), (1740, 120)), scale=0.85, intensity=0.95)
    grain(band)
    # fade the bottom 170px into the page background
    fade = Image.new("L", (1, 300))
    for y in range(300):
        k = 0 if y < 120 else (y - 120) / 170.0
        k = min(1.0, k)
        fade.putpixel((0, y), int(255 * (1 - k * k * (3 - 2 * k))))
    fade = fade.resize((1600, 300))
    band = Image.composite(band, Image.new("RGB", (1600, 300), BG), fade)
    band.save(os.path.join(ROOT, "assets", "aurora-band.webp"), quality=86, method=6)


# ---------------------------------------------------------------- OG cards

def wrap(draw, text, fnt, max_w):
    words = text.split()
    lines, cur = [], ""
    for w in words:
        trial = (cur + " " + w).strip()
        if draw.textlength(trial, font=fnt) <= max_w:
            cur = trial
        else:
            if cur:
                lines.append(cur)
            cur = w
    if cur:
        lines.append(cur)
    return lines


def og_card(path, kicker, title, sub, accent, foot_left, foot_right, stat=None, stat_label="points"):
    W, H = 1200, 630
    img = Image.new("RGB", (W, H), BG)
    ribbon(img, cubic((640, 96), (800, -20), (1020, 0), (1320, 96)), scale=0.5, intensity=0.8)
    grain(img, 4)
    d = ImageDraw.Draw(img)
    # kicker with an accent tick
    d.rectangle([72, 66, 98, 74], fill=accent)
    d.text((112, 56), kicker, font=font("jbmono", 22, 500), fill=(186, 180, 172))
    # title, wrapped to leave room for the stat block
    f_title = font("outfit", 78, 700)
    lines = wrap(d, title, f_title, 760)
    y = 160
    for ln in lines[:2]:
        d.text((72, y), ln, font=f_title, fill=(245, 241, 232))
        y += 88
    if sub:
        f_sub = font("schibsted", 28, 400)
        y += 16
        for ln in wrap(d, sub, f_sub, 700)[:3]:
            d.text((72, y), ln, font=f_sub, fill=(190, 184, 176))
            y += 38
    # stat block, right aligned
    if stat:
        f_stat = font("outfit", 104, 700)
        sw = d.textlength(stat, font=f_stat)
        d.text((1128 - sw, 196), stat, font=f_stat, fill=accent)
        f_lab = font("jbmono", 21, 500)
        lw = d.textlength(stat_label.upper(), font=f_lab)
        d.text((1128 - lw, 312), stat_label.upper(), font=f_lab, fill=(165, 159, 169))
    # footer
    d.line([72, 548, 1128, 548], fill=(50, 49, 54), width=2)
    d.text((72, 568), foot_left, font=font("jbmono", 21, 500), fill=(255, 133, 119))
    tw = d.textlength(foot_right, font=font("jbmono", 21, 400))
    d.text((1128 - tw, 568), foot_right, font=font("jbmono", 21, 400), fill=(165, 159, 169))
    img.save(path, "JPEG", quality=90, optimize=True, progressive=True)


CAT_COLORS = {
    "misc": (255, 133, 119),
    "pwn": (69, 214, 208),
    "crypto": (111, 140, 255),
    "rev": (167, 139, 250),
    "web": (163, 230, 53),
    "forensics": (240, 180, 90),
}


def make_og():
    data = json.load(open(os.path.join(ROOT, "data", "challenges.json"), encoding="utf-8"))
    cats = {c["slug"]: c for c in data["categories"]}
    ev = data["event"]
    out = os.path.join(ROOT, "assets", "og")
    os.makedirs(out, exist_ok=True)

    og_card(
        os.path.join(out, "home.jpg"),
        "BACKDOORCTF 2026  /  ZHAM  /  0XZEN",
        "Open doors.",
        f"Solo entry. {ev['solved']} of {ev['total']} challenges solved, {ev['rank']}rd of {ev['teams']} teams.",
        (255, 133, 119),
        "zham  /  write-ups",
        "15 write-ups",
        stat=f"{ev['points']:,}",
        stat_label="points",
    )
    for ch in data["challenges"]:
        if not ch["writeup"]:
            continue
        cat = cats[ch["category"]]
        accent = CAT_COLORS[ch["category"]]
        og_card(
            os.path.join(out, f"{ch['slug']}.jpg"),
            f"BACKDOORCTF 2026  /  {cat['name'].upper()}  /  SOLO ENTRY",
            ch["name"],
            ch["hook"],
            accent,
            f"zham  /  {ev['rank']}rd of {ev['teams']} teams",
            "write-up",
            stat=str(ch["points"]),
            stat_label="points",
        )


if __name__ == "__main__":
    make_aurora()
    make_og()
    print("art written")
