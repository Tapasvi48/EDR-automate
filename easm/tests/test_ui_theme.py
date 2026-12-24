"""Light / dark theme: the generated colour overrides match the views, and the shell wires the theme in."""
import importlib.util
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[1]


def _gen():
    spec = importlib.util.spec_from_file_location("gen_theme_css", ROOT / "scripts" / "gen_theme_css.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_theme_colors_css_is_current():
    # views changed but the overrides were not regenerated -> hard-coded colours stay light in dark mode
    gen = _gen()
    assert (ROOT / "static" / "theme-colors.css").read_text(encoding="utf-8") == gen.build(), \
        "run: python3 easm/scripts/gen_theme_css.py"


def test_dark_mapping_keeps_hue_and_flips_lightness():
    gen = _gen()
    L0, C0, H0 = gen.to_oklch("#dcefe4")          # pastel green pill background
    L1, C1, H1 = gen.to_oklch(gen.map_bg("#dcefe4"))
    assert L1 < 0.4 < L0 and abs(H1 - H0) < 25
    assert gen.map_bg("#ffffff") == "surface"
    assert gen.contrast(gen.map_fg("#17181c"), "#151b24") >= 7      # ink -> light text on the dark surface
    assert gen.contrast(gen.map_fg("#1e7f4f"), "#151b24") >= 4.5    # coloured text stays readable
    assert gen.map_bg("#2f6bed") is None                            # solid brand fills are kept


def test_light_text_reaches_aa():
    gen = _gen()
    assert gen.contrast(gen.light_fg("#9aa1ab", 5.2)) >= 5.2
    assert gen.light_fg("#17181c", 5.2) is None


def test_index_wires_theme_before_paint():
    html = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
    head = html.split("</head>")[0]
    assert 'darkMode: "class"' in head
    assert "rgb(var(--c-surface) / <alpha-value>)" in head
    assert head.index("aether.theme") < head.index("cdn.tailwindcss.com")   # class set before first paint
    assert "/static/theme-colors.css" in head and "html.dark {" in head
    assert '<script src="/static/theme.js"></script>' in html
