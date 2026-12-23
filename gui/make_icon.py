#!/usr/bin/env python3
"""Generate gui/umbra.ico: an Umbra shield with an eye.

Requires Pillow (python -m pip install Pillow).  The .ico is written as
classic 32-bit BMP frames so rc.exe, Windows and Qt all read it.
"""

import math
import os
import struct
import sys

try:
    from PIL import Image, ImageDraw
except ImportError:  # pragma: no cover
    sys.exit("Pillow is required: python -m pip install Pillow")

SIZE = 1024
SIZES = [16, 24, 32, 48, 64, 128, 256]


def mix(a, b, t):
    return tuple(int(round(a[i] + (b[i] - a[i]) * t)) for i in range(3))


def shield_points(cx, top, half_width, height, steps=180):
    right = []
    for i in range(steps + 1):
        t = i / steps
        if t < 0.18:
            u = (0.18 - t) / 0.18
            factor = 1.0 - 0.18 * u * u
        elif t < 0.45:
            factor = 1.0
        else:
            u = (t - 0.45) / 0.55
            factor = max(0.0, (1.0 - u * u)) ** 0.55
        right.append((cx + half_width * factor, top + height * t))
    left = [(2 * cx - x, y) for (x, y) in reversed(right)]
    return right + left


def eye_points(cx, cy, half_width, half_height, steps=160):
    top = []
    bottom = []
    for i in range(steps + 1):
        x = -1.0 + 2.0 * i / steps
        h = half_height * max(0.0, 1.0 - x * x) ** 0.85
        top.append((cx + x * half_width, cy - h))
        bottom.append((cx + x * half_width, cy + h))
    return top + list(reversed(bottom))


def render():
    img = Image.new("RGBA", (SIZE, SIZE), (0, 0, 0, 0))
    cx = SIZE / 2.0

    shield = shield_points(cx, 0.055 * SIZE, 0.43 * SIZE, 0.90 * SIZE)
    mask = Image.new("L", (SIZE, SIZE), 0)
    ImageDraw.Draw(mask).polygon(shield, fill=255)

    gradient = Image.new("RGBA", (SIZE, SIZE))
    gdraw = ImageDraw.Draw(gradient)
    top_color = (46, 68, 104)
    bottom_color = (12, 19, 33)
    for y in range(SIZE):
        color = mix(top_color, bottom_color, y / (SIZE - 1))
        gdraw.line([(0, y), (SIZE - 1, y)], fill=color + (255,))
    img.paste(gradient, (0, 0), mask)

    draw = ImageDraw.Draw(img)
    draw.line(shield + [shield[0]], fill=(92, 132, 194, 255), width=20,
              joint="curve")

    eye = eye_points(cx, 0.47 * SIZE, 0.28 * SIZE, 0.155 * SIZE)
    draw.polygon(eye, fill=(236, 244, 255, 255))
    draw.line(eye + [eye[0]], fill=(30, 46, 72, 255), width=8, joint="curve")

    iris_r = 0.115 * SIZE
    cy = 0.47 * SIZE
    draw.ellipse([cx - iris_r, cy - iris_r, cx + iris_r, cy + iris_r],
                 fill=(52, 132, 214, 255), outline=(18, 40, 70, 255), width=10)
    pupil_r = 0.058 * SIZE
    draw.ellipse([cx - pupil_r, cy - pupil_r, cx + pupil_r, cy + pupil_r],
                 fill=(6, 10, 18, 255))
    hi_r = 0.024 * SIZE
    hx, hy = cx - 0.035 * SIZE, cy - 0.038 * SIZE
    draw.ellipse([hx - hi_r, hy - hi_r, hx + hi_r, hy + hi_r],
                 fill=(255, 255, 255, 255))
    return img


def write_ico(path, frames):
    entries = []
    payload = b""
    offset = 6 + 16 * len(frames)
    for size, image in frames:
        rgba = image.convert("RGBA")
        pixels = rgba.load()
        xor = bytearray()
        for y in range(size - 1, -1, -1):
            for x in range(size):
                r, g, b, a = pixels[x, y]
                xor += bytes((b, g, r, a))
        row_bytes = ((size + 31) // 32) * 4
        and_mask = bytearray()
        for y in range(size - 1, -1, -1):
            row = bytearray(row_bytes)
            for x in range(size):
                if pixels[x, y][3] < 128:
                    row[x // 8] |= 0x80 >> (x % 8)
            and_mask += row
        header = struct.pack("<IiiHHIIiiII", 40, size, size * 2, 1, 32, 0,
                             len(xor) + len(and_mask), 0, 0, 0, 0)
        data = header + bytes(xor) + bytes(and_mask)
        entries.append((size, len(data), offset))
        payload += data
        offset += len(data)
    with open(path, "wb") as fh:
        fh.write(struct.pack("<HHH", 0, 1, len(frames)))
        for size, length, off in entries:
            fh.write(struct.pack("<BBBBHHII", size % 256, size % 256, 0, 0, 1,
                                 32, length, off))
        fh.write(payload)


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "umbra.ico")
    master = render()
    frames = [(size, master.resize((size, size), Image.LANCZOS))
              for size in SIZES]
    write_ico(out, frames)
    print("wrote %s (%d bytes)" % (out, os.path.getsize(out)))


if __name__ == "__main__":
    main()
