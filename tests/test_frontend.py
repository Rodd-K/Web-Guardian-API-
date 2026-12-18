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


def test_scan_js_never_uses_innerhtml():
    """A scanned server controls header values and cookie names, so we must never render them as HTML."""
    code = (STATIC / "scan.js").read_text(encoding="utf-8")
    stripped = re.sub(r"/\*.*?\*/", "", code, flags=re.S)
    stripped = re.sub(r"//.*", "", stripped)
    for banned in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("):
        assert banned not in stripped


def test_scan_page_pieces_are_present_and_connected():
    page = client.get("/ui/").text
    for needed in ("scan-form", "scan-confirm", 'src="scan.js"', 'src="app.js"', "panel-scan", "panel-validate"):
        assert needed in page
    assert client.get("/ui/scan.js").status_code == 200
    # every element id that scan.js looks up must exist in the HTML
    js = (STATIC / "scan.js").read_text(encoding="utf-8")
    for element_id in re.findall(r'getElementById\("([^"]+)"\)', js):
        assert f'id="{element_id}"' in page, element_id


def test_scan_lessons_match_real_api_messages():
    """The page's explanations are keyed by the API's exact message text."""
    js = (STATIC / "scan.js").read_text(encoding="utf-8")
    from app.schemas import ScanRequest
    import pydantic
    try:
        ScanRequest(url="https://example.com")
    except pydantic.ValidationError as error:
        message = error.errors()[0]["msg"].replace("Value error, ", "")
    assert message in js


def test_dashboard_js_is_safe_and_connected():
    code = (STATIC / "dashboard.js").read_text(encoding="utf-8")
    stripped = re.sub(r"/\*.*?\*/", "", code, flags=re.S)
    stripped = re.sub(r"//.*", "", stripped)
    for banned in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("):
        assert banned not in stripped
    page = client.get("/ui/").text
    assert 'src="dashboard.js"' in page and client.get("/ui/dashboard.js").status_code == 200
    for element_id in re.findall(r'getElementById\("([^"]+)"\)', code):
        assert f'id="{element_id}"' in page, element_id


def test_every_api_path_the_dashboard_calls_exists():
    js = (STATIC / "dashboard.js").read_text(encoding="utf-8") + (STATIC / "scan.js").read_text(encoding="utf-8")
    paths = {p.split("?")[0].rstrip("/") for p in re.findall(r'"(/api/v1/[a-z/]+)', js)}
    known = {route.path for route in app.routes}
    for path in paths:
        assert any(path == r or r.startswith(path + "/") or r.startswith(path + "{") or path.startswith(r.split("{")[0].rstrip("/")) for r in known), path


def test_active_js_is_safe_and_connected():
    code = (STATIC / "active.js").read_text(encoding="utf-8")
    stripped = re.sub(r"/\*.*?\*/", "", code, flags=re.S)
    stripped = re.sub(r"//.*", "", stripped)
    for banned in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("):
        assert banned not in stripped
    page = client.get("/ui/").text
    assert 'src="active.js"' in page and client.get("/ui/active.js").status_code == 200
    for element_id in re.findall(r'getElementById\("([^"]+)"\)', code):
        assert f'id="{element_id}"' in page, element_id
    known = {route.path for route in app.routes}
    for path in set(re.findall(r'"(/api/v1/[a-z/-]+)', code)):
        assert path in known, path


def test_auth_js_is_safe_and_connected():
    code = (STATIC / "auth.js").read_text(encoding="utf-8")
    stripped = re.sub(r"/\*.*?\*/", "", code, flags=re.S)
    stripped = re.sub(r"//.*", "", stripped)
    for banned in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("):
        assert banned not in stripped
    page = client.get("/ui/").text
    assert page.index('src="auth.js"') < page.index('src="app.js"')     # must load first
    for element_id in re.findall(r'getElementById\("([^"]+)"\)', code):
        assert f'id="{element_id}"' in page, element_id
    assert 'id="api-key" type="password"' in page                      # the key is never shown on screen
