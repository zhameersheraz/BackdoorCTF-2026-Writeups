"""Turn the BackdoorCTF owl-shield logo into the site's mark and icons.

Source: scripts/logo-src.png (white background, 256x256).
Outputs:
  assets/mark.png             96x96  cream chip + shield, used in header/footer
  assets/favicon.png          64x64  same design
  assets/apple-touch-icon.png 180x180 full-bleed cream, shield centred
"""

import os
from PIL import Image, ImageDraw

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SRC = os.path.join(HERE, "logo-src.png")
OUT = os.path.join(ROOT, "assets")

CREAM = (243, 238, 227, 255)


def cut_out(img):
    """Drop the white background, un-premultiplying edge pixels."""
    img = img.convert("RGBA")
    px = img.load()
    w, h = img.size
    for y in range(h):
        for x in range(w):
            r, g, b, _ = px[x, y]
            m = min(r, g, b)
            a = (255 - m) / 235.0
            if a <= 0:
                px[x, y] = (0, 0, 0, 0)
                continue
            a = min(a, 1.0)
            if a < 1.0:
                inv = (1 - a) * 255
                r = int(max(0, min(255, (r - inv) / a)))
                g = int(max(0, min(255, (g - inv) / a)))
                b = int(max(0, min(255, (b - inv) / a)))
            px[x, y] = (r, g, b, int(round(a * 255)))
    return img.crop(img.getbbox())


def fit(shield, box):
    """Scale shield to fit inside box (w, h), keeping aspect."""
    sw, sh = shield.size
    k = min(box[0] / sw, box[1] / sh)
    return shield.resize((max(1, round(sw * k)), max(1, round(sh * k))), Image.LANCZOS)


def chip(shield, size, radius, pad_ratio):
    s = size * 4  # supersample
    canvas = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    d = ImageDraw.Draw(canvas)
    d.rounded_rectangle((0, 0, s - 1, s - 1), radius=radius * 4, fill=CREAM)
    inner = int(s * (1 - pad_ratio * 2))
    sh = fit(shield, (inner, inner))
    canvas.alpha_composite(sh, ((s - sh.width) // 2, (s - sh.height) // 2))
    return canvas.resize((size, size), Image.LANCZOS)


def main():
    shield = cut_out(Image.open(SRC))
    print("shield bbox:", shield.size)
    chip(shield, 96, 22, 0.13).save(os.path.join(OUT, "mark.png"), optimize=True)
    chip(shield, 64, 15, 0.13).save(os.path.join(OUT, "favicon.png"), optimize=True)

    s = 720
    canvas = Image.new("RGBA", (s, s), CREAM)
    sh = fit(shield, (int(s * 0.72), int(s * 0.72)))
    canvas.alpha_composite(sh, ((s - sh.width) // 2, (s - sh.height) // 2))
    canvas.resize((180, 180), Image.LANCZOS).save(os.path.join(OUT, "apple-touch-icon.png"), optimize=True)
    print("wrote mark.png, favicon.png, apple-touch-icon.png")


if __name__ == "__main__":
    main()
