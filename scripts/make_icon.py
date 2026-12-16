#!/usr/bin/env python3
"""Generate assets/homand.ico (window and HOMAND.exe icon).

Design matches the in-app brand mark: dark navy rounded tile, cyan ring,
green centre dot. Run:  python scripts/make_icon.py
"""
from pathlib import Path

from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "assets" / "homand.ico"

S = 1024  # draw large, then downsample for clean edges


def draw_tile() -> Image.Image:
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    margin = 56
    radius = 200
    d.rounded_rectangle([margin, margin, S - margin, S - margin], radius=radius, fill=(10, 14, 23, 255))
    # subtle border
    d.rounded_rectangle([margin, margin, S - margin, S - margin], radius=radius,
                        outline=(34, 211, 238, 90), width=14)
    # glow ring
    c = S // 2
    r = int(S * 0.27)
    ring_w = int(S * 0.075)
    d.ellipse([c - r, c - r, c + r, c + r], outline=(34, 211, 238, 255), width=ring_w)
    # centre dot
    r2 = int(S * 0.105)
    d.ellipse([c - r2, c - r2, c + r2, c + r2], fill=(52, 211, 153, 255))
    return img


def main():
    master = draw_tile()
    OUT.parent.mkdir(parents=True, exist_ok=True)
    # Pillow writes every requested size into one .ico file.
    master.save(OUT, format="ICO", sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
    print("wrote", OUT, OUT.stat().st_size, "bytes")


if __name__ == "__main__":
    main()
