import pytest

from app.security.url_validator import validate_target_url


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com",
        "http://example.com",
        "https://example.com/login?next=/home",
        "https://example.com:443",
        "http://example.com:80/path",
        "HTTPS://Example.COM",
        "https://sub.domain.example.co.ke",
        "https://bücher.de",
        "https://example.com.",
        "http://8.8.8.8",
    ],
)
def test_valid_urls(url):
    assert validate_target_url(url) == url


def test_surrounding_whitespace_is_stripped():
    assert validate_target_url("  https://example.com  ") == "https://example.com"


@pytest.mark.parametrize(
    "url",
    [
        # empty / wrong type of input
        "",
        "   ",
        "example.com",
        "localhost",
        # schemes
        "ftp://example.com",
        "javascript:alert(1)",
        "file:///etc/passwd",
        # local names
        "http://localhost",
        "http://app.localhost",
        "http://printer.local",
        "http://db.internal",
        # private, loopback and special IP literals
        "http://127.0.0.1",
        "http://192.168.1.1",
        "http://10.0.0.1",
        "http://172.16.0.1",
        "http://169.254.169.254",
        "http://100.64.0.1",
        "http://0.0.0.0",
        "http://[::1]",
        "http://[::ffff:127.0.0.1]",
        # disguised IP notations
        "http://127.1",
        "http://2130706433",
        "http://0x7f.0.0.1",
        "http://0177.0.0.1",
        # ports, credentials, fragments
        "http://example.com:8080",
        "http://example.com:99999",
        "http://user:password@example.com",
        "http://@example.com",
        "http://example.com#section",
        "http://example.com#",
        # malformed hosts and characters
        "http://example",
        "http://example..com",
        "http://-example.com",
        "http://exa_mple.com",
        "http://example.com\\@evil.com",
        "http://exam ple.com",
        "http://example.com\x00",
        "http://" + "a" * 64 + ".com",
        "https://example.com/" + "a" * 2100,
    ],
)
def test_invalid_urls(url):
    with pytest.raises(ValueError):
        validate_target_url(url)


def test_non_string_input_is_rejected():
    with pytest.raises(ValueError):
        validate_target_url(None)  # type: ignore[arg-type]
