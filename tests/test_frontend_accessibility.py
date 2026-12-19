"""improvements 4.5: static accessibility and language checks of the demo UI (no browser).

What a browser does with these is checked in tests/e2e/test_ui_e2e.py (keyboard, language
switch, busy states). Not a full accessibility audit: no screen-reader session was run.
"""

import json
import re
import subprocess
from html.parser import HTMLParser
from pathlib import Path
from shutil import which

import pytest

FRONTEND = Path(__file__).resolve().parent.parent / "frontend"
HTML = (FRONTEND / "index.html").read_text(encoding="utf-8")
CSS = (FRONTEND / "style.css").read_text(encoding="utf-8")
TRANSLATED = {"label", "button", "h2", "h3", "summary", "p", "small", "title", "strong", "a"}


class _Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.stack: list[tuple[str, dict]] = []
        self.inputs: list[tuple[dict, bool]] = []  # (attributes, inside a <label>)
        self.texts: set[str] = set()
        self.elements: list[tuple[str, dict]] = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        self.elements.append((tag, attrs))
        if tag in ("input", "select", "textarea"):
            self.inputs.append((attrs, any(t == "label" for t, _ in self.stack)))
        if tag not in ("input", "br", "meta", "link"):
            self.stack.append((tag, attrs))

    def handle_endtag(self, tag):
        while self.stack:
            if self.stack.pop()[0] == tag:
                break

    def handle_data(self, data):
        text = " ".join(data.split())
        if text and self.stack and self.stack[-1][0] in TRANSLATED:
            self.texts.add(text)


PAGE = _Page()
PAGE.feed(HTML)


def test_the_page_declares_its_language():
    assert re.search(r'<html lang="(en|fr)"', HTML)


def test_zoom_is_not_blocked():
    viewport = re.search(r'name="viewport" content="([^"]+)"', HTML).group(1)
    assert "user-scalable=no" not in viewport and "maximum-scale" not in viewport


def test_every_visible_field_has_a_label():
    unlabelled = [
        a.get("id")
        for a, labelled in PAGE.inputs
        if not labelled and a.get("type") != "hidden" and not a.get("aria-label")
    ]
    assert unlabelled == []


def test_results_and_status_are_announced():
    live = {a.get("id") for _, a in PAGE.elements if a.get("aria-live")}
    for area in (
        "who",
        "busy",
        "change-result",
        "approve-result",
        "exc-result",
        "en-result",
        "cam-status",
    ):
        assert area in live, area


def test_keyboard_focus_is_visible():
    assert ":focus-visible" in CSS and "outline" in CSS.split(":focus-visible", 1)[1][:120]


def _luminance(hex_colour: str) -> float:
    hex_colour = hex_colour.lstrip("#")
    if len(hex_colour) == 3:
        hex_colour = "".join(c * 2 for c in hex_colour)
    channels = [int(hex_colour[i : i + 2], 16) / 255 for i in (0, 2, 4)]
    linear = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
    return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]


def _contrast(a: str, b: str) -> float:
    la, lb = sorted((_luminance(a), _luminance(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


@pytest.mark.parametrize(
    ("text", "background"),
    [
        # light theme (tokens of :root in frontend/style.css)
        ("#101828", "#f3f5fa"),  # body
        ("#101828", "#ffffff"),  # cards
        ("#475467", "#ffffff"),  # muted text on cards
        ("#475467", "#f7f8fc"),  # muted text on the inner panels and table heads
        ("#ffffff", "#1d4ed8"),  # primary button
        ("#ffffff", "#b42318"),  # danger button
        ("#ffffff", "#1b3a7d"),  # app bar (lighter end of its gradient)
        ("#ffd9d4", "#1b3a7d"),  # busy / error line in the app bar
        ("#7a2e0e", "#fff4d6"),  # exception warning
        ("#101828", "#eef1f8"),  # results
        # dark theme (prefers-color-scheme: dark)
        ("#e8edf8", "#0a1020"),  # body
        ("#e8edf8", "#121a2e"),  # cards
        ("#a6b3cc", "#121a2e"),  # muted text on cards
        ("#a6b3cc", "#17213a"),  # muted text on the inner panels and table heads
        ("#06122e", "#5b8cff"),  # primary button
        ("#2a0a06", "#ff8a7a"),  # danger button
        ("#ffe2a8", "#2f2410"),  # exception warning
        ("#e8edf8", "#0c1427"),  # results
    ],
)
def test_text_contrast_meets_wcag_aa(text, background):
    assert _contrast(text, background) >= 4.5  # colours as written in frontend/style.css


def _dictionary() -> dict:
    node = which("node")
    if node is None:
        pytest.skip("Node not on the PATH")
    script = "import('./i18n.js').then(m => process.stdout.write(JSON.stringify(m.FRENCH)))"
    out = subprocess.run(  # noqa: S603 - fixed command
        [node, "--input-type=module", "-e", script],
        cwd=FRONTEND,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60,
        check=True,
    ).stdout
    return json.loads(out)


def test_every_static_text_has_a_french_translation():
    french = _dictionary()
    missing = sorted(t for t in PAGE.texts if t not in french)
    assert missing == []


def test_the_dictionary_has_no_empty_or_identical_entries():
    french = _dictionary()
    assert all(v.strip() for v in french.values())
    same = [k for k, v in french.items() if k == v and not re.fullmatch(r"[\W\dA-Z_-]+", k)]
    assert same == [] or all(len(k) <= 12 for k in same)  # short proper names may stay
