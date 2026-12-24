#!/usr/bin/env python3
"""Generate easm/static/theme-colors.css: dark-mode overrides for colours that views hard-code.

Most of the console uses theme tokens (bg-surface, text-fg, border-border ...) that switch with the `html.dark`
class on their own. Older views also hard-code light-theme hex colours: Tailwind arbitrary classes
(text-[#6b7280], bg-[#eef3fb], hover:bg-[#f5f6f7]), bg-white, inline styles (style="color:#1e7f4f;background:#dcefe4"),
JS colour maps that end up in inline styles, and SVG fill/stroke attributes. This script scans every file in
easm/static, maps each light colour to a dark counterpart that keeps its hue (in OKLCH), and writes one CSS rule
per target colour, scoped to `html.dark`.

Run it again after changing views:   python3 easm/scripts/gen_theme_css.py
It is deterministic and needs only the standard library.
"""
from __future__ import annotations

import math
import pathlib
import re
import sys
from collections import defaultdict

STATIC = pathlib.Path(__file__).resolve().parent.parent / "static"
OUT = STATIC / "theme-colors.css"

# ------------------------------------------------------------------ colour maths (sRGB <-> OKLab / OKLCH)

def _hex_rgb(h: str) -> tuple[float, float, float]:
    h = h.lstrip("#")
    if len(h) in (3, 4):
        h = "".join(c * 2 for c in h[:3])
    h = h[:6]
    return tuple(int(h[i:i + 2], 16) / 255 for i in (0, 2, 4))  # type: ignore[return-value]


def _lin(c: float) -> float:
    return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4


def _delin(c: float) -> float:
    return 12.92 * c if c <= 0.0031308 else 1.055 * c ** (1 / 2.4) - 0.055


def to_oklch(h: str) -> tuple[float, float, float]:
    r, g, b = (_lin(c) for c in _hex_rgb(h))
    l_ = (0.4122214708 * r + 0.5363325363 * g + 0.0514459929 * b) ** (1 / 3)
    m_ = (0.2119034982 * r + 0.6806995451 * g + 0.1073969566 * b) ** (1 / 3)
    s_ = (0.0883024619 * r + 0.2817188376 * g + 0.6299787005 * b) ** (1 / 3)
    L = 0.2104542553 * l_ + 0.7936177850 * m_ - 0.0040720468 * s_
    a = 1.9779984951 * l_ - 2.4285922050 * m_ + 0.4505937099 * s_
    bb = 0.0259040371 * l_ + 0.7827717662 * m_ - 0.8086757660 * s_
    return L, math.hypot(a, bb), math.degrees(math.atan2(bb, a)) % 360


def _oklch_rgb(L: float, C: float, H: float) -> tuple[float, float, float]:
    a, b = C * math.cos(math.radians(H)), C * math.sin(math.radians(H))
    l_ = (L + 0.3963377774 * a + 0.2158037573 * b) ** 3
    m_ = (L - 0.1055613458 * a - 0.0638541728 * b) ** 3
    s_ = (L - 0.0894841775 * a - 1.2914855480 * b) ** 3
    r = 4.0767416621 * l_ - 3.3077115913 * m_ + 0.2309699292 * s_
    g = -1.2684380046 * l_ + 2.6097574011 * m_ - 0.3413193965 * s_
    bl = -0.0041960863 * l_ - 0.7034186147 * m_ + 1.7076147010 * s_
    return r, g, bl


def from_oklch(L: float, C: float, H: float) -> str:
    L = min(max(L, 0.0), 1.0)
    for _ in range(40):  # reduce chroma until the colour fits in sRGB
        rgb = _oklch_rgb(L, C, H)
        if all(-1e-4 <= c <= 1 + 1e-4 for c in rgb):
            break
        C *= 0.9
    return "#" + "".join(f"{round(min(max(_delin(min(max(c, 0), 1)), 0), 1) * 255):02x}" for c in rgb)


# ------------------------------------------------------------------ light -> dark mapping per role
PAL_H, PAL_C = 258.0, 0.02   # hue / chroma of the dark palette in index.html (slate blue)


def _neutral(C: float, H: float, chroma: float = PAL_C) -> tuple[float, float]:
    """Near-greys take the palette's slate tint so they sit with bg-surface / bg-surface2 instead of looking brown."""
    return (chroma, PAL_H) if C < 0.015 else (C, H)


def map_bg(h: str):
    L, C, H = to_oklch(h)
    if L >= 0.995 and C < 0.01:
        return "surface"
    if L >= 0.80:                                   # light panels and pastel tints -> raised dark panels
        nl = 0.237 + (1 - L) * 0.75
        if C < 0.015:
            nc, H = _neutral(C, H)
        else:
            nc = max(min(C * 1.4, 0.06), 0.035)     # keep tints recognisable (green ok, red error ...)
        return from_oklch(nl, nc, H)
    if L >= 0.60 and C < 0.04:                      # mid greys (progress tracks, inactive bars)
        c2, h2 = _neutral(C, H)
        return from_oklch(0.42, c2, h2)
    return None                                     # saturated or already dark: keep


def map_fg(h: str):
    L, C, H = to_oklch(h)
    if L >= 0.85:
        return None                                 # light text (sits on dark or coloured fills): keep
    if C < 0.045:                                   # neutral ink: invert lightness, keep a faint tint
        nl = 1.061 - 0.657 * L if L <= 0.62 else max(0.62, 1.05 - 0.6 * L)
        c2, h2 = _neutral(C, H, 0.012)
        return from_oklch(max(nl, 0.62), min(c2, 0.02), h2)
    if L < 0.74:                                    # coloured text: lighten until it reads on dark surfaces
        return from_oklch(max(0.76, L + 0.22), min(C, 0.17), H)
    return None


def contrast(a: str, b: str = "#ffffff") -> float:
    def lum(h):
        r, g, bb = (_lin(c) for c in _hex_rgb(h))
        return 0.2126 * r + 0.7152 * g + 0.0722 * bb
    la, lb = sorted((lum(a), lum(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


def light_fg(h: str, target: float):
    """Light theme: darken a hard-coded text colour (same hue) until it reaches `target`:1 on white, or None if it does."""
    if contrast(h) >= target:
        return None
    L, C, H = to_oklch(h)
    if L >= 0.9:
        return None                                 # white-ish text: sits on a coloured fill
    while L > 0.05:
        L -= 0.01
        c = from_oklch(L, C, H)
        if contrast(c) >= target:
            return c
    return None


def map_bd(h: str):
    L, C, H = to_oklch(h)
    if L >= 0.995 and C < 0.01:
        return "surface"
    if L >= 0.75:
        c2, h2 = _neutral(C, H)
        return from_oklch(0.31 + (1 - L) * 0.45, min(c2, 0.05), h2)
    if L < 0.45 and C < 0.04:
        c2, h2 = _neutral(C, H)
        return from_oklch(0.42, c2, h2)
    return None


def map_svg_fill(h: str):
    L, C, H = to_oklch(h)
    if L >= 0.80:
        return map_bg(h)
    if C < 0.04 and L < 0.62:
        return map_fg(h)
    return None


def map_svg_stroke(h: str):
    L, C, H = to_oklch(h)
    if L >= 0.995 and C < 0.01:
        return "surface"
    if L >= 0.75:
        return map_bd(h)
    if C < 0.04 and L < 0.62:
        return map_fg(h)
    return None


def _fmt(v: str, alpha: float | None = None) -> str:
    if v == "surface":
        return f"rgb(var(--c-surface) / {alpha if alpha is not None else 1})"
    if alpha is None or alpha >= 1:
        return v
    r, g, b = (round(c * 255) for c in _hex_rgb(v))
    return f"rgba({r},{g},{b},{alpha:g})"


# ------------------------------------------------------------------ scanning
NAMED = {"white": "#ffffff"}
CLASS_RE = re.compile(r"(?<![\w\-\[:/])((?:(?:hover|group-hover|focus|focus-visible|focus-within|active|placeholder|disabled|last|first|even|odd)\:)*)"
                      r"(!?)(bg|text|border(?:-[trblxy])?|ring|divide|fill|stroke|outline|placeholder)-"
                      r"(\[#[0-9a-fA-F]{3,8}\]|white)(?:/(\d{1,3}))?(?![\w\-\[])")
STYLE_RE = re.compile(r"(?<![\w-])(background-color|background|color|border-color|border(?:-(?:top|bottom|left|right))?|outline)\s*:\s*"
                      r"((?:\d+px\s+(?:solid|dashed|dotted)\s+)?)(#[0-9a-fA-F]{6}|#[0-9a-fA-F]{3})(?![0-9a-fA-F])")
ATTR_RE = re.compile(r"\b(fill|stroke)=\"(#[0-9a-fA-F]{6}|#[0-9a-fA-F]{3})\"")
LIT_RE = re.compile(r"[\"'](#[0-9a-fA-F]{6}|#[0-9a-fA-F]{3})[\"']")
TOKEN_VARIANT_RE = re.compile(r"(?<![\w\-\[:/])((?:hover|group-hover|focus|focus-visible|active):)(bg|text|border)-"
                              r"(bg|surface2?|elevated|border|borderStrong|fg2?|muted|accent2?|good|warn|crit|serious|info|brand)(?:/(\d{1,3}))?(?![\w\-\[])")
TOKENS = {"bg", "surface", "surface2", "elevated", "border", "borderStrong", "fg", "fg2", "muted", "accent", "accent2",
          "good", "warn", "crit", "serious", "info", "brand"}


def css_escape(cls: str) -> str:
    return "".join(c if (c.isalnum() or c in "-_") else "\\" + c for c in cls)


VARIANT_SEL = {
    "": "{c}", "hover:": "{c}:hover", "focus:": "{c}:focus", "focus-visible:": "{c}:focus-visible",
    "focus-within:": "{c}:focus-within", "active:": "{c}:active", "disabled:": "{c}:disabled",
    "group-hover:": ".group:hover {c}", "placeholder:": "{c}::placeholder", "last:": "{c}:last-child",
    "first:": "{c}:first-child", "even:": "{c}:nth-child(even)", "odd:": "{c}:nth-child(odd)",
}


def class_rule(variants: str, util: str, value: str, alpha: str | None, important: str):
    """Return (selector, css-property, mapper) for one arbitrary-colour utility class, or None to skip."""
    cls = f"{variants}{important}{util}-{value}" + (f"/{alpha}" if alpha else "")
    if variants.count(":") > 1:
        return None
    sel_tpl = VARIANT_SEL.get(variants)
    if sel_tpl is None:
        return None
    sel = sel_tpl.format(c="." + css_escape(cls))
    if util == "bg":
        return sel, "background-color", map_bg
    if util in ("text", "placeholder"):
        if util == "placeholder":
            sel = sel + "::placeholder"
        return sel, "color", map_fg
    if util.startswith("border"):
        side = {"border": "", "border-t": "-top", "border-b": "-bottom", "border-l": "-left", "border-r": "-right"}.get(util)
        if side is None:                                   # border-x / border-y
            return (sel, "border-left-color;border-right-color" if util == "border-x" else "border-top-color;border-bottom-color", map_bd)
        return sel, f"border{side}-color", map_bd
    if util == "divide":
        return sel + " > :not([hidden]) ~ :not([hidden])", "border-color", map_bd
    if util == "ring":
        return sel, "--tw-ring-color", map_bd
    if util == "fill":
        return sel, "fill", map_svg_fill
    if util == "stroke":
        return sel, "stroke", map_svg_stroke
    if util == "outline":
        return sel, "outline-color", map_bd
    return None


def build() -> str:
    """Return the generated stylesheet text (no file is written)."""
    files = sorted(p for p in STATIC.rglob("*") if p.suffix in (".js", ".html") and p.is_file())
    text = "\n".join(p.read_text(encoding="utf-8", errors="replace") for p in files)

    rules: dict[tuple[str, str, bool], list[tuple[int, str]]] = defaultdict(list)  # (prop, value, important) -> [(order, selector)]
    seen: set[str] = set()

    def add(sel: str, prop: str, value: str, important: bool, order: int = 0):
        key = sel + "|" + prop
        if key in seen:
            return
        seen.add(key)
        rules[(prop, value, important)].append((order, sel))

    # 1) Tailwind arbitrary / named colour classes
    for m in CLASS_RE.finditer(text):
        variants, important, util, raw, alpha = m.groups()
        hexv = NAMED.get(raw) or raw[1:-1]
        if raw == "white" and util != "bg":
            continue                                   # text-white / border-white sit on coloured fills: keep
        r = class_rule(variants, util, raw, alpha, important)
        if not r:
            continue
        sel, prop, mapper = r
        mapped = mapper(hexv)
        if not mapped:
            continue
        a = int(alpha) / 100 if alpha else None
        for p in prop.split(";"):
            add("html.dark " + sel, p, _fmt(mapped, a), bool(important))

    # 2) inline style literals (and JS colour maps that are written into inline styles)
    style_hits: dict[tuple[str, str], str] = {}
    for m in STYLE_RE.finditer(text):
        prop, pre, hexv = m.groups()
        style_hits[(m.group(0), prop)] = hexv.lower()
    for hexv in {h.lower() for h in LIT_RE.findall(text)}:
        style_hits.setdefault((f"background:{hexv}", "background"), hexv)
        style_hits.setdefault((f"color:{hexv}", "color"), hexv)
        style_hits.setdefault((f"border-color:{hexv}", "border-color"), hexv)
    for (lit, prop), hexv in sorted(style_hits.items(), key=lambda kv: (len(kv[1]), kv[0])):
        lit = lit.replace(hexv.upper(), hexv)
        order = len(hexv)                               # #fff rules first so #fff3dc rules (same selector prefix) win
        if prop in ("background", "background-color"):
            mapped = map_bg(hexv)
            if mapped:
                v = _fmt(mapped)
                add(f'html.dark [style*="{lit}"]', "background", v, True, order)
        elif prop == "color":
            mapped = map_fg(hexv)
            if mapped:
                add(f'html.dark [style^="{lit}"]', "color", _fmt(mapped), True, order)
                add(f'html.dark [style*=";{lit}"]', "color", _fmt(mapped), True, order)
        else:
            mapped = map_bd(hexv)
            if mapped:
                p = "border-color" if prop in ("border", "border-color") else ("outline-color" if prop == "outline" else prop + "-color")
                add(f'html.dark [style*="{lit}"]', p, _fmt(mapped), True, order)

    # 3) SVG presentation attributes (literal, or filled from a JS colour map)
    attr_hits = {(a, h.lower()) for a, h in ATTR_RE.findall(text)}
    for hexv in {h.lower() for h in LIT_RE.findall(text)}:
        attr_hits |= {("fill", hexv), ("stroke", hexv)}
    for attr, hexv in sorted(attr_hits):
        mapped = (map_svg_fill if attr == "fill" else map_svg_stroke)(hexv)
        if mapped:
            add(f'html.dark [{attr}="{hexv}"]', attr, _fmt(mapped), False, 0)

    # 4) light theme: hard-coded text colours below WCAG AA get a darker shade of the same hue. Plain `html` prefix
    #    (0,1,1) beats the utility class but not its hover variant; html.dark rules (0,2,1) beat these again.
    #    Pills put text on a pastel fill, so inline / colour-map text aims higher than plain text classes.
    for m in CLASS_RE.finditer(text):
        variants, important, util, raw, alpha = m.groups()
        if util != "text" or raw == "white" or alpha or variants not in ("",):
            continue
        hexv = raw[1:-1].lower()
        fixed = light_fg(hexv, 5.2)
        if fixed:
            sel = "." + css_escape(f"{important}text-{raw}")
            add("html " + sel, "color", fixed, bool(important), 2)
            if not map_fg(hexv):                        # no dark rule: keep the original in dark
                add("html.dark " + sel, "color", hexv, bool(important), 3)
    for (lit, prop), hexv in sorted(style_hits.items(), key=lambda kv: (len(kv[1]), kv[0])):
        if prop != "color":
            continue
        fixed = light_fg(hexv, 5.4)
        if not fixed:
            continue
        lit = lit.replace(hexv.upper(), hexv)
        for sel in (f'[style^="{lit}"]', f'[style*=";{lit}"]'):
            add("html " + sel, "color", fixed, True, 10 + len(hexv))
            if not map_fg(hexv):
                add("html.dark " + sel, "color", hexv, True, 20 + len(hexv))

    # 5) token hover/focus variants must still win over the overrides above (same element, higher specificity)
    for m in TOKEN_VARIANT_RE.finditer(text):
        variant, util, tok, alpha = m.groups()
        cls = f"{variant}{util}-{tok}" + (f"/{alpha}" if alpha else "")
        sel = VARIANT_SEL[variant].format(c="." + css_escape(cls))
        a = int(alpha) / 100 if alpha else 1
        prop = {"bg": "background-color", "text": "color", "border": "border-color"}[util]
        add("html.dark " + sel, prop, f"rgb(var(--c-{tok}) / {a:g})", False, 1)

    out = ["/* GENERATED by easm/scripts/gen_theme_css.py — do not edit by hand; run the script after changing views.",
           "   Dark-mode counterparts for light colours that views hard-code (Tailwind arbitrary classes, bg-white,",
           "   inline styles, JS colour maps, SVG attributes). Hue is kept, lightness is flipped (OKLCH). */"]
    for (prop, value, important), sels in sorted(rules.items(), key=lambda kv: (min(o for o, _ in kv[1]), kv[0])):
        sel_list = sorted({s for _, s in sels})
        out.append(",\n".join(sel_list) + " { " + f"{prop}: {value}{' !important' if important else ''}" + "; }")
    return "\n".join(out) + "\n"


def main() -> int:
    css = build()
    OUT.write_text(css, encoding="utf-8")
    print(f"wrote {OUT} ({OUT.stat().st_size // 1024} KB, {css.count(' { ')} rules)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
