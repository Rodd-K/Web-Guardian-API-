"""Tests for the browser page served at /ui/.

The most useful test sends every example button on the page to the real API
and checks the page's promise (data-expect) is true, so the examples shown to
students can never drift out of date.
"""

import re
from pathlib import Path

from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)
STATIC = Path(__file__).resolve().parents[1] / "app" / "static"


def test_page_is_served():
    response = client.get("/ui/")
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    assert "webGuardian" in response.text


def test_ui_without_slash_redirects():
    response = client.get("/ui", follow_redirects=False)
    assert response.status_code in (301, 307)
    assert response.headers["location"].endswith("/ui/")


def test_css_and_js_are_served():
    assert client.get("/ui/style.css").status_code == 200
    js = client.get("/ui/app.js")
    assert js.status_code == 200
    assert "fetch(" in js.text


def test_api_routes_still_work_next_to_the_page():
    assert client.get("/health").status_code == 200
    assert client.get("/").json()["application"] == "webGuardian"
    assert client.get("/docs").status_code == 200


def test_every_example_button_matches_the_real_api():
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    examples = re.findall(r'data-url="([^"]+)"\s+data-expect="(\d+)"', html)
    assert len(examples) >= 8
    for url, expected in examples:
        response = client.post("/api/v1/validate", json={"url": url})
        assert response.status_code == int(expected), url


def test_every_rejection_message_has_a_lesson():
    """If a rule's wording changes in url_validator.py, the page must follow."""
    js = (STATIC / "app.js").read_text(encoding="utf-8")
    validator = (STATIC.parent / "security" / "url_validator.py").read_text(encoding="utf-8")
    messages = re.findall(r'raise ValueError\(\s*"([^"{]+)"', validator)
    assert messages
    # Messages built with f-strings (the length rule) are covered by the fallback text.
    for message in messages:
        assert message in js, f"app.js has no explanation for: {message}"


def test_javascript_never_uses_innerhtml():
    """Teaching rule: show text with textContent so user input cannot run as code."""
    code = (STATIC / "app.js").read_text(encoding="utf-8")
    code_without_comments = re.sub(r"/\*.*?\*/", "", code, flags=re.S)
    code_without_comments = re.sub(r"//.*", "", code_without_comments)
    assert "innerHTML" not in code_without_comments
