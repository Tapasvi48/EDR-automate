"""Console shell: the icon rail + section list (AREAS in app.js) keeps every page reachable and lists the pages other
branches are building, and index.html styles the shell with theme tokens only."""
import pathlib
import re

STATIC = pathlib.Path(__file__).resolve().parents[1] / "static"
APP = (STATIC / "app.js").read_text(encoding="utf-8")


def _block(name):
    start = APP.index(f"const {name} = ")
    end = APP.index("\n};", start) if name == "AREA_OF_GROUP" else APP.index("\n];", start)
    return APP[start:end]


def test_every_nav_page_has_a_place_in_the_shell():
    nav = re.findall(r'^\s*\["([a-z0-9]+)", "[^"]*", "([^"]*)"', _block("NAV"), re.M)
    areas = _block("AREAS")
    groups = {a or b for a, b in re.findall(r'"([^"]*)":\s*\[|\b([A-Za-z]+):\s*\["', _block("AREA_OF_GROUP"))}
    assert nav, "NAV list not found"
    for rid, group in nav:
        if rid == "search":
            continue   # the ⌘K action lives in the top bar
        assert f'"{rid}"' in areas or group in groups, f"{rid} ({group!r}) has no place in the rail"


def test_rail_areas_and_pending_routes():
    areas = _block("AREAS")
    for label in ("Command Home", "Attack Surface", "Risk & Remediation", "Queries", "Scanning", "Configurations"):
        assert f'label: "{label}"' in areas
    for rid in ("seeds", "remediation", "widgets", "scans", "logbook", "rules"):
        assert f'["{rid}", ' in areas, rid
    # the groups other helpers file new pages under map into an area
    aog = _block("AREA_OF_GROUP")
    for g in ('"Attack Surface"', '"External Attack Surface"', "Risk:", "Queries:", "Scanning:", "Configurations:"):
        assert g in aog, g


def test_listed_pages_win_over_old_aliases_and_header_has_action_slot():
    assert "!VIEWS[route] && !listed && ROUTE_ALIASES[route]" in APP
    assert 'id="page-actions"' in APP and "function setPageActions(" in APP


def test_shell_css_uses_theme_tokens():
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    start = html.index("/* ---- console shell")
    css = html[start:html.index("/* ---- phones", start)]
    for cls in (".rail-item.on", ".np-link.on", ".np-cap", ".shell-side.is-drawer", ".tb-btn"):
        assert cls in css, cls
    assert not re.search(r"#[0-9a-fA-F]{3,6}\b", css), "hard-coded colour in the shell CSS breaks the dark theme"
