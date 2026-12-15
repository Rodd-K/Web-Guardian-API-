import pytest

from app.ratelimit import limiter


@pytest.fixture(autouse=True)
def _fresh_rate_limit(monkeypatch):
    monkeypatch.setenv("WEBGUARDIAN_RATE_LIMIT", "1000")
    limiter.reset()
    yield
    limiter.reset()


@pytest.fixture(scope="session")
def lab():
    """Real practice servers on free ports (127.0.0.1 only)."""
    from lab.practice_server import start_lab

    servers = start_lab(0, 0, 0)
    yield servers
    servers.stop()


@pytest.fixture
def lab_mode(monkeypatch, lab):
    monkeypatch.setenv("WEBGUARDIAN_LAB_MODE", "1")
    monkeypatch.setenv("WEBGUARDIAN_LAB_CA", lab.ca_file)
    return lab
