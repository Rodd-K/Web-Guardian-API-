from fastapi.testclient import TestClient

from app import __version__
from app.main import app

client = TestClient(app)


def test_root():
    response = client.get("/")
    assert response.status_code == 200
    body = response.json()
    assert body["application"] == "webGuardian"
    assert body["version"] == __version__


def test_health():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "healthy", "service": "webGuardian"}


def test_validate_accepts_public_url():
    response = client.post("/api/v1/validate", json={"url": "https://example.com"})
    assert response.status_code == 200
    assert response.json() == {
        "success": True,
        "website": "https://example.com",
        "message": "URL passed initial validation.",
        "scan_started": False,
    }


def test_validate_rejects_local_address():
    response = client.post("/api/v1/validate", json={"url": "http://127.0.0.1"})
    assert response.status_code == 422
    assert "not allowed" in response.text or "blocked" in response.text


def test_validate_rejects_missing_url():
    response = client.post("/api/v1/validate", json={})
    assert response.status_code == 422


def test_swagger_docs_are_available():
    assert client.get("/docs").status_code == 200
    assert client.get("/openapi.json").status_code == 200
