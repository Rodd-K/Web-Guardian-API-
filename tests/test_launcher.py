"""The packaged-program launcher: data folder, ports, exposure rules and the keys command."""

import socket
import sys
from pathlib import Path

import pytest

from app import launcher


def clean_env(monkeypatch, *names):
    """Make sure these variables are unset now AND are put back as they were after the test.
    (monkeypatch.delenv on a missing variable records nothing, so a value set later would leak.)"""
    for name in names:
        monkeypatch.setenv(name, "x")
        monkeypatch.delenv(name)


def test_default_data_dir_is_per_user_and_not_the_program_folder(monkeypatch, tmp_path):
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    assert launcher.default_data_dir() == tmp_path / "webguardian"
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    assert launcher.default_data_dir() == tmp_path / "webGuardian"
    monkeypatch.setattr(sys, "platform", "darwin")
    assert "Application Support" in str(launcher.default_data_dir())


def test_find_free_port_skips_a_busy_port():
    with socket.socket() as busy:
        busy.bind(("127.0.0.1", 0))
        busy.listen()
        port = busy.getsockname()[1]
        assert launcher.find_free_port("127.0.0.1", port) != port


def test_find_free_port_gives_up_clearly():
    with socket.socket() as busy:
        busy.bind(("127.0.0.1", 0))
        busy.listen()
        with pytest.raises(OSError, match="No free port"):
            launcher.find_free_port("127.0.0.1", busy.getsockname()[1], tries=1)


def test_prepare_environment_sets_db_but_respects_explicit_choice(monkeypatch, tmp_path):
    clean_env(monkeypatch, "WEBGUARDIAN_DB")
    launcher.prepare_environment(tmp_path / "data")
    import os
    assert os.environ["WEBGUARDIAN_DB"] == str(tmp_path / "data" / "webguardian.db")
    assert (tmp_path / "data").is_dir()
    monkeypatch.setenv("WEBGUARDIAN_DB", "/somewhere/else.db")
    launcher.prepare_environment(tmp_path / "data2")
    assert os.environ["WEBGUARDIAN_DB"] == "/somewhere/else.db"


def test_lab_option_uses_a_writable_folder(monkeypatch, tmp_path):
    clean_env(monkeypatch, "WEBGUARDIAN_LAB_DIR", "WEBGUARDIAN_LAB_MODE", "WEBGUARDIAN_LAB_CA")
    launcher.prepare_environment(tmp_path, lab=True)
    import os
    assert os.environ["WEBGUARDIAN_LAB_DIR"] == str(tmp_path / "lab")
    assert os.environ["WEBGUARDIAN_LAB_CA"].endswith("lab-ca.pem") and os.environ["WEBGUARDIAN_LAB_MODE"] == "1"


def test_network_exposure_requires_api_keys(monkeypatch):
    clean_env(monkeypatch, "WEBGUARDIAN_AUTH")
    assert launcher.check_exposure("127.0.0.1") is None and launcher.check_exposure("localhost") is None
    assert "Refusing" in launcher.check_exposure("0.0.0.0")
    monkeypatch.setenv("WEBGUARDIAN_AUTH", "1")
    assert launcher.check_exposure("0.0.0.0") is None


def test_main_refuses_open_network_without_auth(monkeypatch, capsys):
    clean_env(monkeypatch, "WEBGUARDIAN_AUTH")
    assert launcher.main(["--host", "0.0.0.0", "--no-browser"]) == 2
    assert "Refusing to listen" in capsys.readouterr().err


def test_version_flag(capsys):
    with pytest.raises(SystemExit) as stop:
        launcher.main(["--version"])
    assert stop.value.code == 0 and "webGuardian" in capsys.readouterr().out


def test_keys_command_uses_the_data_folder(monkeypatch, tmp_path, capsys):
    clean_env(monkeypatch, "WEBGUARDIAN_DB")
    assert launcher.main(["--data-dir", str(tmp_path), "keys", "create", "Acme", "--scopes", "scan,history"]) == 0
    out = capsys.readouterr().out
    assert "wg_" in out and (tmp_path / "webguardian.db").exists()
    assert launcher.main(["--data-dir", str(tmp_path), "keys", "list"]) == 0
    assert "Acme" in capsys.readouterr().out


def test_entry_script_exists_and_calls_the_launcher():
    text = (Path(__file__).parent.parent / "webguardian.py").read_text()
    assert "from app.launcher import main" in text and "freeze_support" in text
