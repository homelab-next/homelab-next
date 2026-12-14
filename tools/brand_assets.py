#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: brand-assets
#   kind: tool
#   purpose: Generate the logo mark, favicon, banner and social card (SVG, PNG, ICO) of the "Registry" brand from docs/brand/brand.yml, with the text converted to paths from the vendored fonts.
#   owner: maintainers
#   trigger: [make:brand]
#   inputs: docs/brand/brand.yml; the fonts under tools/brand/fonts/; the brand extra (fonttools, cairosvg)
#   outputs: the files under docs/brand/ (mark, favicon, banner and social SVGs, the social preview PNGs, favicon.ico, apple-touch-icon.png, org-avatar.png from the 2x2 favicon)
#   exit:
#     "0": every file written
#     "2": the settings file is missing or malformed, or the brand extra is not installed
"""The "Registry" brand: capabilities as cells in a registry, one cell lifted out of its slot.

    python tools/brand_assets.py [--brand-dir DIR]     (``make brand``)

Reads ``docs/brand/brand.yml`` and writes the rest of ``docs/brand/``.  Output is byte for byte the
same on every run: numbers are rounded to two decimals, no time stamps or metadata are written,
and text is turned into outline paths from the fonts vendored in ``tools/brand/fonts/`` (advance
widths from ``hmtx``, pair kerning from GPOS ``kern``), so no ``<text>`` element and no font
reference reaches an SVG.  Needs the ``brand`` extra: ``pip install -e '.[brand]'``.
"""

from __future__ import annotations

import argparse
import struct
import sys
from pathlib import Path

try:
    import cairosvg
    from fontTools.pens.svgPathPen import SVGPathPen
    from fontTools.pens.transformPen import TransformPen
    from fontTools.ttLib import TTFont
except ImportError as exc:  # pragma: no cover - exercised only without the extra
    print(
        f"brand_assets: the brand extra is not installed ({exc}); pip install -e '.[brand]'",
        file=sys.stderr,
    )
    raise SystemExit(2) from exc

import yaml

ROOT = Path(__file__).resolve().parent.parent
FONTS = Path(__file__).resolve().parent / "brand" / "fonts"

PALETTE = {
    "dark": {
        "bg": "#070f26",
        "line": "#1c2f5e",
        "fg": "#f3f6ff",
        "muted": "#9fb0d9",
        "accent": "#38d0c4",
    },
    "light": {
        "bg": "#f6f8fc",
        "line": "#d3dcee",
        "fg": "#0b1f4b",
        "muted": "#4a5a80",
        "accent": "#0e9488",
    },
}
AVATAR_BG = "#070f26"
REQUIRED = ("prefix", "suffix", "tagline", "line2", "url", "chips", "cell")


def num(value: float) -> str:
    """A number as short fixed text: two decimals, no trailing zeros, never ``-0``."""
    text = f"{value:.2f}".rstrip("0").rstrip(".")
    return "0" if text in ("-0", "") else text


class Font:
    """One TrueType font: outlines, advances and GPOS pair kerning."""

    def __init__(self, filename: str) -> None:
        self.ttf = TTFont(FONTS / filename)
        self.upm = self.ttf["head"].unitsPerEm
        self.cmap = self.ttf.getBestCmap()
        self.glyphs = self.ttf.getGlyphSet()
        self.hmtx = self.ttf["hmtx"]
        self.cap_height = getattr(self.ttf["OS/2"], "sCapHeight", 0) or int(self.upm * 0.7)
        self._pairs = self._kern_lookups()

    def _kern_lookups(self) -> list:
        gpos = self.ttf["GPOS"].table if "GPOS" in self.ttf else None
        if gpos is None or gpos.FeatureList is None:
            return []
        indexes: list[int] = []
        for record in gpos.FeatureList.FeatureRecord:
            if record.FeatureTag == "kern":
                for i in record.Feature.LookupListIndex:
                    if i not in indexes:
                        indexes.append(i)
        subtables = []
        for i in sorted(indexes):
            lookup = gpos.LookupList.Lookup[i]
            for sub in lookup.SubTable:
                if lookup.LookupType == 9:  # extension: unwrap
                    sub = sub.ExtSubTable
                    kind = sub.LookupType if hasattr(sub, "LookupType") else 2
                else:
                    kind = lookup.LookupType
                if kind == 2:
                    subtables.append(sub)
        return subtables

    def kern(self, left: str, right: str) -> int:
        """The summed first-glyph advance adjustment (font units) of the pair, over the kern lookups."""
        total = 0
        for sub in self._pairs:
            value = _pair_value(sub, left, right)
            if value is not None:
                total += getattr(value, "XAdvance", 0) or 0
        return total

    def glyph_name(self, char: str) -> str:
        name = self.cmap.get(ord(char))
        if name is None:
            raise SystemExit(f"brand_assets: {char!r} is not in the font")
        return name


def _pair_value(sub, left: str, right: str):
    """The first glyph's ValueRecord of a PairPos subtable for the pair, or None."""
    cov = sub.Coverage.glyphs
    if left not in cov:
        return None
    if sub.Format == 1:
        for rec in sub.PairSet[cov.index(left)].PairValueRecord:
            if rec.SecondGlyph == right:
                return rec.Value1
        return None
    class1 = sub.ClassDef1.classDefs.get(left, 0)
    class2 = sub.ClassDef2.classDefs.get(right, 0)
    rec = sub.Class1Record[class1].Class2Record[class2]
    return rec.Value1 if rec.Value1 is not None and rec.Value1.XAdvance else None


def layout(
    font: Font, text: str, size: float, tracking_em: float = 0.0
) -> tuple[list[tuple[str, float]], float]:
    """Glyph names with their x origin, and the total advance, in px at ``size``."""
    scale = size / font.upm
    x = 0.0
    out: list[tuple[str, float]] = []
    names = [font.glyph_name(c) for c in text]
    for i, name in enumerate(names):
        out.append((name, x))
        adv = font.hmtx[name][0]
        if i + 1 < len(names):
            adv += font.kern(name, names[i + 1])
        x += adv * scale + tracking_em * size
    return out, x


def text_width(font: Font, text: str, size: float, tracking_em: float = 0.0) -> float:
    _, width = layout(font, text, size, tracking_em)
    return width - tracking_em * size  # no tracking after the last glyph


def fit_size(
    font: Font, text: str, size: float, max_width: float, tracking_em: float = 0.0
) -> float:
    width = text_width(font, text, size, tracking_em)
    return size if width <= max_width else size * max_width / width


def glyph_path(
    font: Font, runs: list[tuple[str, float]], size: float, x0: float, baseline: float
) -> str:
    """The ``d`` attribute for glyphs placed at ``x0`` + their offsets on ``baseline``."""
    scale = size / font.upm
    parts = []
    for name, dx in runs:
        pen = SVGPathPen(font.glyphs, ntos=num)
        font.glyphs[name].draw(TransformPen(pen, (scale, 0, 0, -scale, x0 + dx, baseline)))
        parts.append(pen.getCommands())
    return "".join(parts)


def text_elem(
    font: Font,
    text: str,
    size: float,
    x: float,
    baseline: float,
    fill: str,
    tracking_em: float = 0.0,
) -> str:
    runs, _ = layout(font, text, size, tracking_em)
    return f'<path fill="{fill}" d="{glyph_path(font, runs, size, x, baseline)}"/>'


def wordmark(
    fonts: dict[str, Font],
    cfg: dict,
    pal: dict,
    x: float,
    baseline: float,
    size: float,
    max_width: float,
) -> str:
    """prefix in fg, suffix in accent, set solid with a 0.02 em gap, tracking -0.01 em."""
    font, track, gap = fonts["display"], -0.01, 0.02

    def total(s: float) -> float:
        return (
            text_width(font, cfg["prefix"], s, track)
            + gap * s
            + text_width(font, cfg["suffix"], s, track)
        )

    s = size if total(size) <= max_width else size * max_width / total(size)
    first = text_elem(font, cfg["prefix"], s, x, baseline, pal["fg"], track)
    x2 = x + text_width(font, cfg["prefix"], s, track) + gap * s
    return first + text_elem(font, cfg["suffix"], s, x2, baseline, pal["accent"], track)


def mark_body(cfg: dict, pal: dict) -> str:
    row, col = cfg["cell"]
    out = []
    for r in range(3):
        for c in range(3):
            x, y = 7 + c * 29, 13 + r * 29
            if (r, c) == (row, col):
                out.append(
                    f'<rect x="{num(x + 1.5)}" y="{num(y + 1.5)}" width="19" height="19" rx="4" fill="none" '
                    f'stroke="{pal["accent"]}" stroke-width="3" opacity="0.55"/>'
                )
                out.append(
                    f'<rect x="{num(x + 8)}" y="{num(y - 8)}" width="22" height="22" rx="5" fill="{pal["accent"]}"/>'
                )
            else:
                out.append(
                    f'<rect x="{x}" y="{y}" width="22" height="22" rx="5" fill="{pal["fg"]}"/>'
                )
    return "".join(out)


def favicon_body(pal: dict) -> str:
    fg, ac = pal["fg"], pal["accent"]
    return (
        f'<rect x="8" y="16" width="38" height="38" rx="8" fill="{fg}"/>'
        f'<rect x="8" y="62" width="38" height="38" rx="8" fill="{fg}"/>'
        f'<rect x="54" y="62" width="38" height="38" rx="8" fill="{fg}"/>'
        f'<rect x="64" y="6" width="34" height="34" rx="8" fill="{ac}"/>'
    )


def svg(width: int, height: int, body: str, label: str, background: str | None = None) -> str:
    bg = f'<rect width="{width}" height="{height}" fill="{background}"/>' if background else ""
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" role="img" aria-label="{label}">{bg}{body}</svg>\n'
    )


def place_mark(cfg: dict, pal: dict, x: float, y: float, size: float) -> str:
    return f'<g transform="translate({num(x)} {num(y)}) scale({num(size / 100)})">{mark_body(cfg, pal)}</g>'


def banner(cfg: dict, theme: str, fonts: dict[str, Font]) -> str:
    pal = PALETTE[theme]
    body = place_mark(cfg, pal, 72, 72, 176)
    body += wordmark(fonts, cfg, pal, 296, 178, 118, 900)
    size = fit_size(fonts["medium"], cfg["tagline"], 28, 900)
    body += text_elem(fonts["medium"], cfg["tagline"], size, 300, 238, pal["muted"])
    return svg(1280, 320, body, f"{cfg['prefix']}{cfg['suffix']}", pal["bg"])


def social(cfg: dict, theme: str, fonts: dict[str, Font]) -> str:
    pal = PALETTE[theme]
    body = place_mark(cfg, pal, 96, 88, 112)
    body += wordmark(fonts, cfg, pal, 96, 368, 150, 1000)
    disp, med, mono = fonts["display"], fonts["medium"], fonts["mono"]
    size = fit_size(disp, cfg["tagline"], 38, 1080)
    body += text_elem(disp, cfg["tagline"], size, 98, 446, pal["fg"])
    size = fit_size(med, cfg["line2"], 28, 1080)
    body += text_elem(med, cfg["line2"], size, 98, 494, pal["muted"])
    body += f'<path d="M96 540H1184" stroke="{pal["line"]}" stroke-width="2" fill="none"/>'
    body += text_elem(mono, cfg["url"], 22, 98, 586, pal["muted"])
    widths = [text_width(med, chip, 20) + 32 for chip in cfg["chips"]]
    x = 1184 - (sum(widths) + 10 * (len(widths) - 1))
    baseline = 563 + 17 + med.cap_height / med.upm * 20 / 2
    for chip, width in zip(cfg["chips"], widths, strict=True):
        body += (
            f'<rect x="{num(x + 0.75)}" y="563.75" width="{num(width - 1.5)}" height="32.5" rx="16.25" '
            f'fill="none" stroke="{pal["accent"]}" stroke-width="1.5"/>'
        )
        body += text_elem(med, chip, 20, x + 16, baseline, pal["fg"])
        x += width + 10
    return svg(1280, 640, body, f"{cfg['prefix']}{cfg['suffix']}", pal["bg"])


def avatar_svg(cfg: dict, size: int) -> str:
    mark = 0.78 * size
    off = (size - mark) / 2
    body = place_mark(cfg, PALETTE["dark"], off, off, mark)
    return svg(size, size, body, f"{cfg['prefix']}{cfg['suffix']}", AVATAR_BG)


# The favicon's cells span x 8..98 and y 6..100 of its 100-unit box, so the avatar centres that box,
# not the viewBox: the lifted cell would otherwise pull the mark off centre.
FAVICON_BOX = (8, 6, 98, 100)


def favicon_avatar_svg(cfg: dict, size: int) -> str:
    """The 2x2 favicon at 78% on a solid square: the org avatar, which GitHub shows at about 20 px."""
    x0, y0, x1, y1 = FAVICON_BOX
    scale = 0.78 * size / max(x1 - x0, y1 - y0)
    tx = (size - (x1 - x0) * scale) / 2 - x0 * scale
    ty = (size - (y1 - y0) * scale) / 2 - y0 * scale
    body = f'<g transform="translate({num(tx)} {num(ty)}) scale({num(scale)})">{favicon_body(PALETTE["dark"])}</g>'
    return svg(size, size, body, f"{cfg['prefix']}{cfg['suffix']}", AVATAR_BG)


def png(markup: str, width: int, height: int) -> bytes:
    return cairosvg.svg2png(bytestring=markup.encode(), output_width=width, output_height=height)


def ico(images: list[tuple[int, bytes]]) -> bytes:
    """An ICO container of PNG images: no time stamps, entries in the order given."""
    out = struct.pack("<HHH", 0, 1, len(images))
    offset = 6 + 16 * len(images)
    for size, data in images:
        out += struct.pack("<BBBBHHII", size % 256, size % 256, 0, 0, 1, 32, len(data), offset)
        offset += len(data)
    return out + b"".join(data for _, data in images)


def build(cfg: dict) -> dict[str, bytes | str]:
    fonts = {
        "display": Font("InterDisplay-SemiBold.ttf"),
        "medium": Font("Inter-Medium.ttf"),
        "mono": Font("LiberationMono-Regular.ttf"),
    }
    label = f"{cfg['prefix']}{cfg['suffix']}"
    files: dict[str, bytes | str] = {}
    for theme, pal in PALETTE.items():
        files[f"mark-{theme}.svg"] = svg(100, 100, mark_body(cfg, pal), label)
        files[f"favicon-{theme}.svg"] = svg(100, 100, favicon_body(pal), label)
        files[f"banner-{theme}.svg"] = banner(cfg, theme, fonts)
        card = social(cfg, theme, fonts)
        files[f"social-{theme}.svg"] = card
        files[f"social-preview-{theme}.png"] = png(card, 1280, 640)
    files["favicon.ico"] = ico([(n, png(files["favicon-light.svg"], n, n)) for n in (16, 32, 48)])
    files["apple-touch-icon.png"] = png(avatar_svg(cfg, 180), 180, 180)
    files["org-avatar.png"] = png(favicon_avatar_svg(cfg, 500), 500, 500)
    return files


def load_settings(path: Path) -> dict:
    try:
        cfg = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise SystemExit(f"brand_assets: cannot read {path}: {exc}") from exc
    missing = [k for k in REQUIRED if not isinstance(cfg, dict) or k not in cfg]
    if missing:
        raise SystemExit(f"brand_assets: {path} lacks {', '.join(missing)}")
    row_col = cfg["cell"]
    if not (
        isinstance(row_col, list)
        and len(row_col) == 2
        and all(isinstance(v, int) and 0 <= v <= 2 for v in row_col)
    ):
        raise SystemExit(f"brand_assets: {path}: cell must be [row, col], each 0 to 2")
    return cfg


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument(
        "--brand-dir",
        type=Path,
        default=ROOT / "docs" / "brand",
        help="folder holding brand.yml, which receives the files (default: this checkout's docs/brand)",
    )
    args = parser.parse_args(argv)
    brand = args.brand_dir
    cfg = load_settings(brand / "brand.yml")
    for name, data in build(cfg).items():
        (brand / name).write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))
        print(f"wrote docs/brand/{name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
