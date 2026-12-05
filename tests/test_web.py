"""The web page in `web/`: served at `/` under the strict CSP, and written so that CSP and escaping hold."""

from __future__ import annotations

import re
from collections.abc import Iterator
from html.parser import HTMLParser

import pytest
from fastapi.testclient import TestClient

from triage.api import WEB_DIR, create_app
from triage.config import Settings
from triage.security import SECURITY_HEADERS

CSP = SECURITY_HEADERS["Content-Security-Policy"]
INDEX = (WEB_DIR / "index.html").read_text(encoding="utf-8")
APP_JS = (WEB_DIR / "app.js").read_text(encoding="utf-8")
STYLES = (WEB_DIR / "styles.css").read_text(encoding="utf-8")


@pytest.fixture
def client(settings: Settings) -> Iterator[TestClient]:
    with TestClient(create_app(settings)) as test_client:  # the default web_dir: the committed page
        yield test_client


class _Page(HTMLParser):
    """Collects what the checks below need from index.html."""

    def __init__(self) -> None:
        super().__init__()
        self.scripts: list[dict[str, str | None]] = []
        self.styles = 0
        self.style_attrs = 0
        self.fields: list[str] = []
        self.label_for: set[str] = set()
        self.in_label = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = dict(attrs)
        self.style_attrs += "style" in attributes
        if tag == "script":
            self.scripts.append(attributes)
        elif tag == "style":
            self.styles += 1
        elif tag == "label":
            self.in_label += 1
            if attributes.get("for"):
                self.label_for.add(str(attributes["for"]))
        elif tag in {"input", "select", "textarea"} and not self.in_label:  # a field inside its label is labelled
            self.fields.append(str(attributes.get("id")))

    def handle_endtag(self, tag: str) -> None:
        if tag == "label":
            self.in_label -= 1


def _parsed() -> _Page:
    page = _Page()
    page.feed(INDEX)
    return page


def test_root_serves_the_page_with_the_csp(client: TestClient) -> None:
    page = client.get("/")
    assert page.status_code == 200
    assert page.headers["content-type"].startswith("text/html")
    assert page.headers["content-security-policy"] == CSP
    assert '<script src="app.js" defer></script>' in page.text
    assert '<link rel="stylesheet" href="styles.css">' in page.text


@pytest.mark.parametrize(("path", "media_type"), [("/app.js", "javascript"), ("/styles.css", "text/css")])
def test_script_and_stylesheet_are_served(client: TestClient, path: str, media_type: str) -> None:
    response = client.get(path)
    assert response.status_code == 200
    assert media_type in response.headers["content-type"]
    assert response.headers["content-security-policy"] == CSP
    assert response.headers["x-content-type-options"] == "nosniff"


def test_api_routes_still_win_over_the_page(client: TestClient) -> None:
    assert client.get("/healthz").json() == {"status": "ok", "mode": "offline"}
    assert client.get("/api/samples").status_code == 200


def test_page_needs_no_inline_script_or_style() -> None:
    page = _parsed()
    assert page.scripts == [{"src": "app.js", "defer": None}]  # one external script, nothing inline
    assert page.styles == 0
    assert page.style_attrs == 0
    assert "style=" not in APP_JS and ".style." not in APP_JS


def test_page_loads_nothing_from_other_origins() -> None:
    for text in (INDEX, APP_JS, STYLES):
        urls = set(re.findall(r"https?://[^\s\"')]+", text))
        assert urls <= {"http://www.w3.org/2000/svg"}, urls
    assert "@import" not in STYLES and "url(" not in STYLES


def test_report_strings_are_never_parsed_as_html() -> None:
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
        assert sink not in APP_JS, sink
    assert "textContent" in APP_JS


def test_every_field_has_a_label() -> None:
    page = _parsed()
    assert page.fields, "the form has fields"
    assert set(page.fields) <= page.label_for, set(page.fields) - page.label_for


def test_accessibility_hooks_are_in_place() -> None:
    assert 'class="skip-link" href="#results"' in INDEX
    assert 'role="status" aria-live="polite"' in INDEX
    assert 'aria-busy="false"' in INDEX and 'setAttribute("aria-busy"' in APP_JS
    assert 'byId("results-heading").focus()' in APP_JS
    assert "@media (prefers-reduced-motion: no-preference)" in STYLES
    assert "@media (prefers-color-scheme: dark)" in STYLES
    for severity in ("SEV1", "SEV2", "SEV3", "SEV4"):  # severity is text plus a distinct icon, never colour alone
        assert f'id="i-{severity.lower()}"' in INDEX
        assert f".sev-{severity}" in STYLES
