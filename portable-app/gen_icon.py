#!/usr/bin/env python3
# PairIP Patcher — on-device PairIP/IdentityCrisis workflow and portable builder
# Copyright (C) 2026-2027 itsnomy and PairIP Patcher contributors
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# This file is part of PairIP Patcher. It is licensed under the GNU AGPL v3
# or later; see LICENSE and NOTICE. AGPL Section 7 terms for bundled Reseam
# and Identity Crisis material apply to that upstream material and are
# reproduced in NOTICE and THIRD_PARTY_NOTICES.md.

"""gen_icon.py — generate the PairIP Patcher launcher icons (stdlib only).

Art: dark navy rounded-square background, cyan shield, white "P" monogram.
Rendered once on an 864 px master and box-downscaled to every Android density:

  mipmap-<density>/ic_launcher.png        legacy full-bleed icon
  mipmap-<density>/ic_launcher_round.png  same art (launchers mask it)
  mipmap-<density>/ic_launcher_fg.png     adaptive foreground (transparent bg)
  mipmap-anydpi-v26/ic_launcher.xml       adaptive icon (API 26+)
  mipmap-anydpi-v26/ic_launcher_round.xml
  values/ic_launcher_colors.xml
"""

import math
import struct
import zlib
from pathlib import Path

MASTER = 864
FG_SCALE = 0.94  # adaptive foreground content scale (safe zone is ~61% of 108 dp)

BG_TOP = (15, 23, 42)       # #0f172a
BG_BOTTOM = (2, 6, 23)      # #020617
SHIELD_TOP = (34, 211, 238)  # #22d3ee
SHIELD_BOTTOM = (3, 105, 161)  # #0369a1
FG_COLOR = (248, 250, 252)   # #f8fafc

# Shield geometry, normalized to the [0,1] canvas.
CX = 0.5
HALF_W = 0.245
Y_TOP = 0.19
Y_WAIST = 0.545
Y_BOTTOM = 0.81
CORNER = 0.055

# "P" monogram geometry (absolute, before scale-about-center).
P_STEM_X0 = 0.395
P_STEM_X1 = 0.49
P_STEM_Y0 = 0.30
P_STEM_Y1 = 0.71
P_BOWL_CX = 0.49
P_BOWL_CY = 0.425
P_BOWL_RO = 0.125
P_BOWL_RI = 0.065

DENSITIES = [("mdpi", 48), ("hdpi", 72), ("xhdpi", 96), ("xxhdpi", 144), ("xxxhdpi", 192)]


def _lerp(a, b, t):
    return tuple(a[i] + (b[i] - a[i]) * t for i in range(3))


def _arc(ccx, ccy, r, a0, a1, n):
    return [
        (ccx + r * math.cos(a0 + (a1 - a0) * i / n),
         ccy + r * math.sin(a0 + (a1 - a0) * i / n))
        for i in range(n + 1)
    ]


def _scale(v, s):
    return 0.5 + (v - 0.5) * s


def shield_polygon(s):
    """Shield outline as normalized points, scaled about the canvas center."""
    hw = HALF_W * s
    yt = _scale(Y_TOP, s)
    yw = _scale(Y_WAIST, s)
    yb = _scale(Y_BOTTOM, s)
    r = CORNER * s
    cx = CX
    pts = []
    pts += _arc(cx - hw + r, yt + r, r, math.pi, 1.5 * math.pi, 8)
    pts += _arc(cx + hw - r, yt + r, r, 1.5 * math.pi, 2 * math.pi, 8)
    pts.append((cx + hw, yw))
    pts.append((cx, yb))
    pts.append((cx - hw, yw))
    return pts


def _shield_spans(poly, yc):
    xs = []
    n = len(poly)
    for i in range(n):
        x0, y0 = poly[i]
        x1, y1 = poly[(i + 1) % n]
        if (y0 <= yc < y1) or (y1 <= yc < y0):
            t = (yc - y0) / (y1 - y0)
            xs.append(x0 + t * (x1 - x0))
    xs.sort()
    return [(xs[i], xs[i + 1]) for i in range(0, len(xs) - 1, 2)]


def _p_spans(yc, s):
    """White "P": stem rectangle plus the right half of a ring (the bowl)."""
    spans = []
    sx0 = _scale(P_STEM_X0, s)
    sx1 = _scale(P_STEM_X1, s)
    sy0 = _scale(P_STEM_Y0, s)
    sy1 = _scale(P_STEM_Y1, s)
    if sy0 <= yc <= sy1:
        spans.append((sx0, sx1))
    bcx = _scale(P_BOWL_CX, s)
    bcy = _scale(P_BOWL_CY, s)
    ro = P_BOWL_RO * s
    ri = P_BOWL_RI * s
    dy = yc - bcy
    if abs(dy) <= ro:
        xo = bcx + math.sqrt(max(0.0, ro * ro - dy * dy))
        xi = bcx + math.sqrt(max(0.0, ri * ri - dy * dy)) if abs(dy) <= ri else bcx
        spans.append((xi, xo))
    return spans


def _fill_row(img, y, spans, color, alpha=255):
    base = y * MASTER * 4
    px = bytes((int(round(color[0])), int(round(color[1])), int(round(color[2])), alpha))
    for xa, xb in spans:
        x0 = max(0, int(round(xa * MASTER)))
        x1 = min(MASTER, int(round(xb * MASTER)))
        if x1 <= x0:
            continue
        img[base + x0 * 4:base + x1 * 4] = px * (x1 - x0)


def build_master(foreground=False):
    """Render the icon art at MASTER x MASTER."""
    img = bytearray(MASTER * MASTER * 4)
    if not foreground:
        for y in range(MASTER):
            c = _lerp(BG_TOP, BG_BOTTOM, (y + 0.5) / MASTER)
            _fill_row(img, y, [(0.0, 1.0)], c)
    poly = shield_polygon(FG_SCALE if foreground else 1.0)
    for y in range(MASTER):
        yc = (y + 0.5) / MASTER
        spans = _shield_spans(poly, yc)
        if spans:
            t = min(1.0, max(0.0, (yc - Y_TOP) / (Y_BOTTOM - Y_TOP)))
            _fill_row(img, y, spans, _lerp(SHIELD_TOP, SHIELD_BOTTOM, t))
        pspans = _p_spans(yc, FG_SCALE if foreground else 1.0)
        if pspans:
            _fill_row(img, y, pspans, FG_COLOR)
    return img


def box_scale(src, sw, sh, dw, dh):
    """Non-integer box downscale of an RGBA buffer."""
    out = bytearray(dw * dh * 4)
    for y in range(dh):
        ys0 = int(math.floor(y * sh / dh))
        ys1 = min(sh, int(math.ceil((y + 1) * sh / dh)))
        if ys1 <= ys0:
            ys1 = ys0 + 1
        for x in range(dw):
            xs0 = int(math.floor(x * sw / dw))
            xs1 = min(sw, int(math.ceil((x + 1) * sw / dw)))
            if xs1 <= xs0:
                xs1 = xs0 + 1
            r = g = b = a = n = 0
            for sy in range(ys0, ys1):
                row = sy * sw * 4
                for sx in range(xs0, xs1):
                    o = row + sx * 4
                    r += src[o]
                    g += src[o + 1]
                    b += src[o + 2]
                    a += src[o + 3]
                    n += 1
            o = (y * dw + x) * 4
            out[o] = r // n
            out[o + 1] = g // n
            out[o + 2] = b // n
            out[o + 3] = a // n
    return out


def write_png(path, w, h, rgba):
    def chunk(tag, data):
        return (struct.pack(">I", len(data)) + tag + data
                + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF))

    raw = bytearray()
    stride = w * 4
    for y in range(h):
        raw.append(0)
        raw += rgba[y * stride:(y + 1) * stride]
    data = b"\x89PNG\r\n\x1a\n"
    data += chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0))
    data += chunk(b"IDAT", zlib.compress(bytes(raw), 9))
    data += chunk(b"IEND", b"")
    path.write_bytes(data)


ADAPTIVE_XML = """<?xml version="1.0" encoding="utf-8"?>
<adaptive-icon xmlns:android="http://schemas.android.com/apk/res/android">
    <background android:drawable="@color/ic_launcher_background"/>
    <foreground android:drawable="@mipmap/ic_launcher_fg"/>
</adaptive-icon>
"""

COLORS_XML = """<?xml version="1.0" encoding="utf-8"?>
<resources>
    <color name="ic_launcher_background">#0F172A</color>
</resources>
"""


def generate(res_dir):
    res_dir = Path(res_dir)
    legacy = build_master(foreground=False)
    adaptive = build_master(foreground=True)
    for name, size in DENSITIES:
        d = res_dir / f"mipmap-{name}"
        d.mkdir(parents=True, exist_ok=True)
        rgba = box_scale(legacy, MASTER, MASTER, size, size)
        write_png(d / "ic_launcher.png", size, size, rgba)
        (d / "ic_launcher_round.png").write_bytes((d / "ic_launcher.png").read_bytes())
        fg = box_scale(adaptive, MASTER, MASTER, size, size)
        write_png(d / "ic_launcher_fg.png", size, size, fg)
    anydpi = res_dir / "mipmap-anydpi-v26"
    anydpi.mkdir(parents=True, exist_ok=True)
    (anydpi / "ic_launcher.xml").write_text(ADAPTIVE_XML)
    (anydpi / "ic_launcher_round.xml").write_text(ADAPTIVE_XML)
    values = res_dir / "values"
    values.mkdir(parents=True, exist_ok=True)
    (values / "ic_launcher_colors.xml").write_text(COLORS_XML)
    return res_dir


if __name__ == "__main__":
    out = Path(__file__).resolve().parent / "res"
    generate(out)
    print(f"icons written to {out}")
