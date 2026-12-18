import pytest

from app.ratelimit import limiter


@pytest.fixture(autouse=True)
def _fresh_rate_limit(monkeypatch, tmp_path):
    monkeypatch.setenv("WEBGUARDIAN_RATE_LIMIT", "1000")
    # Every test gets its OWN empty history database, so tests never touch real data.
    monkeypatch.setenv("WEBGUARDIAN_DB", str(tmp_path / "test-history.db"))
    limiter.reset()
    yield
    limiter.reset()


@pytest.fixture(scope="session")
def lab(tmp_path_factory):
    """Real practice servers on free ports (127.0.0.1 only). Their webroot is a temp folder."""
    from lab.practice_server import start_lab

    servers = start_lab(0, 0, 0, webroot=tmp_path_factory.mktemp("webroot"))
    yield servers
    servers.stop()


@pytest.fixture
def lab_mode(monkeypatch, lab):
    monkeypatch.setenv("WEBGUARDIAN_LAB_MODE", "1")
    monkeypatch.setenv("WEBGUARDIAN_LAB_CA", lab.ca_file)
    return lab
