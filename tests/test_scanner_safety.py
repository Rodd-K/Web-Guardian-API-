"""The scanner makes real connections, so these tests prove it can't be aimed at private things."""

import socket

import pytest

from app.config import Settings, get_settings
from app.scanner import network
from app.scanner.network import TargetRefused, fetch_with_redirects, resolve_safe
from app.security.url_validator import validate_target_url


def fake_dns(mapping):
    def getaddrinfo(host, port, *a, **k):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port)) for ip in mapping[host]]
    return getaddrinfo


def test_refuses_when_any_address_is_private(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", fake_dns({"tricky.example": ["93.184.216.34", "10.0.0.7"]}))
    with pytest.raises(TargetRefused):
        resolve_safe("tricky.example", 443, get_settings())


@pytest.mark.parametrize("ip", ["127.0.0.1", "10.1.2.3", "192.168.0.1", "169.254.169.254", "172.16.0.1", "100.64.0.1"])
def test_private_ranges_refused(monkeypatch, ip):
    monkeypatch.setattr(socket, "getaddrinfo", fake_dns({"x.example": [ip]}))
    with pytest.raises(TargetRefused):
        resolve_safe("x.example", 443, get_settings())


def test_public_address_accepted(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", fake_dns({"ok.example": ["93.184.216.34"]}))
    assert resolve_safe("ok.example", 443, get_settings()) == ["93.184.216.34"]


def test_lab_mode_only_relaxes_loopback():
    assert validate_target_url("https://localhost:8443", lab_mode=True)
    assert validate_target_url("http://127.0.0.1:9000/x", lab_mode=True)
    for bad in ("http://10.0.0.1", "http://169.254.169.254", "https://192.168.1.1:8443", "http://metadata.google.internal"):
        with pytest.raises(ValueError):
            validate_target_url(bad, lab_mode=True)
    with pytest.raises(ValueError):
        validate_target_url("https://localhost:8443")  # lab mode off


def test_connection_uses_vetted_ip_not_hostname(monkeypatch):
    """Anti DNS-rebinding: after the check we connect to the IP, never re-resolve the name."""
    monkeypatch.setattr(socket, "getaddrinfo", fake_dns({"ok.example": ["93.184.216.34"]}))
    seen = []

    def fake_connect(address, *a, **k):
        seen.append(address[0])
        raise OSError("stop here")

    monkeypatch.setattr(socket, "create_connection", fake_connect)
    result = fetch_with_redirects("https://ok.example/", get_settings())
    assert result.error  # the (fake) connection failed, and was reported
    assert seen == ["93.184.216.34"]


def _redirecting(monkeypatch, location):
    """Make the first hop answer with a redirect to `location`."""
    calls = []

    def fake_fetch_once(url, addresses, settings, deadline):
        calls.append(url)
        return network.Hop(url=url, scheme="https", host="ok.example", port=443, status=302, reason="Found",
                           headers=[("Location", location)])

    monkeypatch.setattr(socket, "getaddrinfo", fake_dns({"ok.example": ["93.184.216.34"]}))
    monkeypatch.setattr(network, "fetch_once", fake_fetch_once)
    return calls


@pytest.mark.parametrize("target", ["http://169.254.169.254/latest/meta-data", "file:///etc/passwd",
                                    "http://10.0.0.1/", "gopher://ok.example/"])
def test_redirects_to_dangerous_places_are_not_followed(monkeypatch, target):
    calls = _redirecting(monkeypatch, target)
    result = fetch_with_redirects("https://ok.example/", get_settings())
    assert calls == ["https://ok.example/"]  # never fetched the second URL
    assert result.notes


def test_redirect_loop_stops(monkeypatch):
    calls = _redirecting(monkeypatch, "https://ok.example/")
    result = fetch_with_redirects("https://ok.example/", get_settings())
    assert len(calls) <= get_settings().max_redirects + 1
    assert result.notes
