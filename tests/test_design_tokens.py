"""The design tokens hold the contrast they promise (W3-7).

`styles.css` says every value is a token, and the colours that carry meaning (severity, status,
evidence) are exactly the ones an analyst reads at 10-11 px in a badge. Nothing checked them: the
CRITICAL badge was 4.46:1 on the dark surface, below WCAG AA. These tests compute the WCAG 2.x
contrast of each meaningful foreground on the background it is actually drawn on, in both themes,
with the badge tints alpha-blended over the surface underneath. Badge text is small and not bold
enough for the large-text exception, so 4.5:1 applies throughout.

The same file holds the line on the other half of the design-system item: no undefined token, and
no request to a third-party host from the page (the fonts are served by ReTrace itself).
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "reforge" / "web"
CSS = (WEB / "styles.css").read_text(encoding="utf-8")
HTML = (WEB / "index.html").read_text(encoding="utf-8")

AA = 4.5


# --------------------------------------------------------------------------- token parsing
def _block(selector: str) -> str:
    """Body of the first rule whose selector is exactly `selector`."""
    start = CSS.index(selector + "{") + len(selector) + 1
    return CSS[start:CSS.index("\n}", start)]


def _declarations(body: str) -> dict[str, str]:
    body = re.sub(r"/\*.*?\*/", "", body, flags=re.S)
    return {m.group(1): m.group(2).strip() for m in re.finditer(r"(--[\w-]+)\s*:\s*([^;]+);", body)}


def _theme(name: str) -> dict[str, str]:
    """Tokens in effect for a theme: `:root` holds the dark theme, the light block overrides it."""
    tokens = _declarations(_block(":root"))
    tokens.update(_declarations(_block(':root,:root[data-theme="dark"]')))
    if name == "light":
        tokens.update(_declarations(_block(':root[data-theme="light"]')))
    return tokens


THEMES = {name: _theme(name) for name in ("dark", "light")}


def _resolve(tokens: dict[str, str], value: str, depth: int = 0) -> str:
    m = re.fullmatch(r"var\((--[\w-]+)\)", value.strip())
    if not m:
        return value.strip()
    assert depth < 10, f"token cycle at {value}"
    assert m.group(1) in tokens, f"undefined token {m.group(1)}"
    return _resolve(tokens, tokens[m.group(1)], depth + 1)


def _rgba(value: str) -> tuple[float, float, float, float]:
    value = value.strip().lower()
    m = re.fullmatch(r"#([0-9a-f]{6})", value)
    if m:
        h = m.group(1)
        return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16), 1.0
    m = re.fullmatch(r"#([0-9a-f]{3})", value)
    if m:
        return (*(int(c * 2, 16) for c in m.group(1)), 1.0)
    m = re.fullmatch(r"rgba?\(([^)]+)\)", value)
    if m:
        parts = [p.strip() for p in m.group(1).split(",")]
        r, g, b = (float(p) for p in parts[:3])
        return r, g, b, float(parts[3]) if len(parts) > 3 else 1.0
    raise AssertionError(f"not a colour this test understands: {value!r}")


def _colour(theme: str, token: str) -> tuple[float, float, float, float]:
    tokens = THEMES[theme]
    return _rgba(_resolve(tokens, f"var({token})"))


def _over(top, bottom) -> tuple[float, float, float]:
    """`top` alpha-composited over an opaque `bottom`."""
    a = top[3]
    return tuple(top[i] * a + bottom[i] * (1 - a) for i in range(3))


def _luminance(rgb) -> float:
    def channel(c: float) -> float:
        c = c / 255
        return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4
    r, g, b = (channel(c) for c in rgb[:3])
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def contrast(fg, bg) -> float:
    hi, lo = sorted((_luminance(fg), _luminance(bg)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


def drawn(theme: str, fg: str, tint: str | None, surface: str) -> float:
    """Contrast of `fg` text on `tint` laid over `surface` (all token names)."""
    ground = _over(_colour(theme, surface), (0, 0, 0))
    if tint:
        ground = _over(_colour(theme, tint), ground)
    return contrast(_over(_colour(theme, fg), ground), ground)


# --------------------------------------------------------------------------- the pairs
#: Every surface a panel, row, card or input is painted with.
SURFACES = ("--bg", "--surface", "--surface-2", "--surface-3")

#: A badge is a word on a tint of its own colour. It sits on a panel (`--surface`) or on a
#: hovered / nested row (`--surface-2`).
BADGE_GROUNDS = ("--surface", "--surface-2")

SEVERITY_BADGES = {
    "CRITICAL": ("--sev-crit", "--crit-soft"),
    "HIGH": ("--sev-high", "--high-soft"),
    "MEDIUM": ("--sev-med", "--med-soft"),
    "LOW": ("--sev-low", "--low-soft"),
    "INFO": ("--sev-info", "--info-soft"),
}

#: Status and evidence badges: confirmed / ok, gate (needs a human decision, truncated evidence,
#: needs dynamic validation), deny (failed, refused), evidence source (accent), unknown tone.
STATUS_BADGES = {
    "ok": ("--ok", "--ok-soft"),
    "gate": ("--gate", "--gate-soft"),
    "deny": ("--deny", "--deny-soft"),
    "accent / evidence source": ("--accent", "--accent-soft"),
    "unknown": ("--tone-unknown", "--tone-unknown-soft"),
}

#: Solid fills with text on them (primary button, gate and deny actions, accent fills).
SOLID_FILLS = {
    "primary button": ("--btn-fg", "--btn-bg"),
    "accent fill": ("--on-accent", "--accent"),
    "gate fill": ("--on-gate", "--gate"),
    "deny fill": ("--on-deny", "--deny"),
}


def _cases():
    for theme in THEMES:
        for word, (fg, tint) in SEVERITY_BADGES.items():
            for ground in BADGE_GROUNDS:
                yield pytest.param(theme, fg, tint, ground, id=f"{theme}-sev-{word}-on-{ground[2:]}")
            # The severity word without a tint (severity chart labels, risk band).
            yield pytest.param(theme, fg, None, "--surface", id=f"{theme}-sev-{word}-bare")
        for word, (fg, tint) in STATUS_BADGES.items():
            for ground in BADGE_GROUNDS:
                yield pytest.param(theme, fg, tint, ground,
                                   id=f"{theme}-status-{word.split()[0]}-on-{ground[2:]}")
        # Text tokens on every surface. `--faint` is the evidence count and confidence in a
        # finding row and the location under its title: data, not decoration.
        for fg in ("--text", "--muted", "--faint"):
            for ground in SURFACES:
                yield pytest.param(theme, fg, None, ground, id=f"{theme}-{fg[2:]}-on-{ground[2:]}")
        # The neutral badge (class, tool, count) is muted text on --surface-3.
        yield pytest.param(theme, "--muted", "--surface-3", "--surface", id=f"{theme}-neutral-badge")
        for word, (fg, fill) in SOLID_FILLS.items():
            yield pytest.param(theme, fg, fill, "--surface", id=f"{theme}-{word.replace(' ', '-')}")


@pytest.mark.parametrize("theme,fg,tint,ground", list(_cases()))
def test_meaningful_colour_meets_wcag_aa(theme, fg, tint, ground):
    ratio = drawn(theme, fg, tint, ground)
    assert ratio >= AA, (
        f"{theme} theme: {fg} on {tint or ground} over {ground} is {ratio:.2f}:1, below {AA}:1. "
        "Move the foreground by the smallest step that passes and keep its hue.")


def test_the_contrast_arithmetic_is_right():
    """Anchors from the WCAG definition, so a broken helper cannot pass every case above."""
    assert contrast((0, 0, 0), (255, 255, 255)) == pytest.approx(21.0)
    assert contrast((255, 255, 255), (255, 255, 255)) == pytest.approx(1.0)
    assert contrast(_rgba("#767676"), _rgba("#ffffff")) == pytest.approx(4.54, abs=0.01)


def test_both_themes_define_every_token_the_checks_read():
    names = {t for pairs in (SEVERITY_BADGES, STATUS_BADGES, SOLID_FILLS) for p in pairs.values()
             for t in p} | set(SURFACES) | {"--text", "--muted", "--faint"}
    for theme, tokens in THEMES.items():
        missing = sorted(n for n in names if n not in tokens)
        assert not missing, f"{theme} theme lacks {missing}"


# --------------------------------------------------------------------------- token integrity
def test_every_referenced_token_is_defined():
    """`var(--panel)` resolved to nothing, so the resend button had no background at all."""
    defined = set(re.findall(r"(--[\w-]+)\s*:", CSS))
    used = set(re.findall(r"var\((--[\w-]+)\s*\)", CSS))     # a var() with a fallback is allowed
    assert not sorted(used - defined), f"undefined tokens: {sorted(used - defined)}"


#: Literal colours outside the token blocks that are there on purpose, as (selector, colour).
#: The graph node glyph is white on a coloured node in both themes; it moves to tokens with the
#: theme-aware graph (design-system-integrity item 3). There are no print rules with colours.
HEX_ALLOWED = {(".tm-node-icon", "#fff")}


def test_no_literal_colour_outside_the_token_blocks():
    """Every value is a token (the stylesheet's own rule 3). The skip link drew with #111827 and
    #60a5fa, a palette from outside the system."""
    css = CSS
    for selector in (":root", ':root,:root[data-theme="dark"]', ':root[data-theme="light"]'):
        start = css.index(selector + "{")
        css = css[:start] + css[css.index("\n}", start) + 2:]
    css = re.sub(r"/\*.*?\*/", lambda m: " " * len(m.group(0)), css, flags=re.S)
    found = set()
    for m in re.finditer(r"#[0-9a-fA-F]{3,8}\b", css):
        opening = css.rfind("{", 0, m.start())
        before = max(css.rfind("}", 0, opening), css.rfind("{", 0, opening))   # @media nesting
        found.add((" ".join(css[before + 1:opening].split()), m.group(0).lower()))
    assert found <= HEX_ALLOWED, f"literal colours outside the tokens: {sorted(found - HEX_ALLOWED)}"


# --------------------------------------------------------------------------- local fonts
def test_the_page_requests_nothing_from_another_host():
    """In a client lab the page must not depend on, or announce itself to, a third party."""
    hosts = re.findall(r'(?:href|src)\s*=\s*"(?:https?:)?//[^"]+"', HTML)
    assert not hosts, f"index.html loads from another host: {hosts}"
    assert not re.search(r"@import|url\(\s*['\"]?(?:https?:)?//", CSS), \
        "styles.css loads from another host"


def test_the_fonts_are_served_locally_with_their_licence():
    faces = re.findall(r"@font-face\s*{([^}]*)}", CSS)
    assert faces, "no @font-face: the UI would fall back to whatever the system has"
    families = set()
    for face in faces:
        families.update(re.findall(r"font-family:\s*\"([^\"]+)\"", face))
        for url in re.findall(r"url\(\"?([^\")]+)\"?\)", face):
            assert url.startswith("/fonts/"), f"font not served by ReTrace: {url}"
            assert (WEB / url.lstrip("/")).is_file(), f"missing font file {url}"
    assert {"IBM Plex Sans", "IBM Plex Mono"} <= families
    licence = (WEB / "fonts" / "OFL.txt").read_text(encoding="utf-8")
    assert "SIL Open Font License" in licence and "IBM Corp." in licence
