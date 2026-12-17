"""CLI sign-in checks, independent of installed browsers and live accounts."""

from __future__ import annotations

import json
import logging
from unittest.mock import MagicMock, Mock

import pytest
import yaml
from click.testing import CliRunner

from tests.test_qr_login import _FakeQrClient
from xhs_cli import cookies, qr_login
from xhs_cli.cli import cli
from xhs_cli.commands import auth
from xhs_cli.exceptions import NeedVerifyError, XhsApiError

PROFILE = {"user_id": "real-user", "nickname": "Alice", "red_id": "alice"}


@pytest.fixture(autouse=True)
def sandbox(tmp_path, monkeypatch):
    monkeypatch.setattr(cookies, "get_config_dir", lambda: tmp_path)
    monkeypatch.setattr(cookies, "extract_browser_cookies", Mock(return_value=("test", {"a1": "private-value"})))
    monkeypatch.setattr(auth.webbrowser, "open_new_tab", Mock(return_value=True))
    monkeypatch.setattr(auth, "XhsClient", MagicMock())
    monkeypatch.setattr(qr_login, "XhsClient", _FakeQrClient)
    monkeypatch.setattr(
        qr_login, "_ensure_camoufox_ready", Mock(side_effect=qr_login.BrowserQrLoginUnavailable("test"))
    )
    monkeypatch.setattr(qr_login.time, "sleep", Mock())
    client = auth.XhsClient.return_value.__enter__.return_value
    client.get_self_info.return_value = PROFILE
    return client


def terminal(monkeypatch, *, accept=True):
    monkeypatch.setattr(auth, "sys", Mock(stdin=Mock(isatty=lambda: True)))
    monkeypatch.setattr(auth.click, "confirm", Mock(return_value=accept))


@pytest.mark.parametrize("args", [[], ["--browser"], ["--browser", "--cookie-source", "firefox"]])
def test_browser_verifies_before_saving(args, monkeypatch, sandbox):
    terminal(monkeypatch)
    sandbox.get_self_info.side_effect = [{"guest": True}, PROFILE]
    result = CliRunner().invoke(cli, ["login", "--json", *args])
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["data"]["user"]["id"] == PROFILE["user_id"]
    assert sandbox.get_self_info.call_count == 2
    if args:
        auth.webbrowser.open_new_tab.assert_called_once_with(qr_login.LOGIN_URL)
    else:
        auth.webbrowser.open_new_tab.assert_not_called()
    cookies.extract_browser_cookies.assert_called_once_with("firefox" if "firefox" in args else "auto")
    assert cookies.load_saved_cookies()["a1"] == "private-value"
    assert "private-value" not in result.output


@pytest.mark.parametrize("cmd", ["login", "status", "whoami"])
@pytest.mark.parametrize("profile", [{"guest": True, **PROFILE}, {"basic_info": {"guest": True, **PROFILE}}, {}])
def test_guest_not_authenticated(cmd, profile, sandbox, monkeypatch):
    cookies.save_cookies({"a1": "previous"})
    sandbox.get_self_info.return_value = profile
    monkeypatch.setattr(auth, "run_client_action", lambda ctx, fn: profile)
    result = CliRunner().invoke(cli, [cmd, "--yaml"])
    assert result.exit_code == 1
    assert yaml.safe_load(result.stdout)["error"]["code"] == "not_authenticated"
    assert cookies.load_saved_cookies()["a1"] == "previous"


@pytest.mark.parametrize(
    "args", [["--qrcode", "--browser"], ["--qrcode", "--cookie-source", "chrome"], ["--timeout", "2"], ["--browser"]]
)
def test_invalid_combination_or_no_tty(args):
    result = CliRunner().invoke(cli, ["login", *args, "--json"])
    assert result.exit_code == 1
    assert json.loads(result.stdout)["error"]["code"] == "invalid_input"
    auth.webbrowser.open_new_tab.assert_not_called()
    cookies.extract_browser_cookies.assert_not_called()


@pytest.mark.parametrize("opened,code", [(True, "cancelled"), (False, "browser_unavailable")])
def test_browser_cancelled_or_missing(monkeypatch, opened, code):
    terminal(monkeypatch, accept=False)
    auth.webbrowser.open_new_tab.return_value = opened
    result = CliRunner().invoke(cli, ["login", "--browser", "--json"])
    assert result.exit_code == 1
    assert json.loads(result.stdout)["error"]["code"] == code
    cookies.extract_browser_cookies.assert_not_called()
    assert not cookies.get_cookie_path().exists()


def test_qr_status_to_stderr_and_no_sensitive_logs(caplog):
    caplog.set_level(logging.DEBUG)
    result = CliRunner().invoke(cli, ["login", "--qrcode", "--json"])
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["data"]["user"]["id"] == PROFILE["user_id"]
    assert "Scan the QR code" in result.stderr
    assert "█" in result.stderr
    assert cookies.load_saved_cookies()["web_session"] == "real-session"
    for sensitive in ("real-session", "real-sec", "qr-1", "guest-session", "code-1", "https://example.com/qr"):
        assert sensitive not in result.output + caplog.text


def test_qr_rejects_guest_despite_successful_confirmation(monkeypatch):
    cookies.save_cookies({"a1": "previous"})
    monkeypatch.setattr(_FakeQrClient, "get_self_info", lambda self: {"guest": True, **PROFILE})
    result = CliRunner().invoke(cli, ["login", "--qrcode", "--json"])
    assert result.exit_code == 1
    assert json.loads(result.stdout)["error"]["code"] == "not_authenticated"
    assert cookies.load_saved_cookies()["a1"] == "previous"


def test_qr_does_not_retry_verification_challenge(monkeypatch):
    poll = Mock(side_effect=NeedVerifyError("verification", "private-value"))
    monkeypatch.setattr(_FakeQrClient, "check_qr_status", poll)
    result = CliRunner().invoke(cli, ["login", "--qrcode", "--json"])
    assert result.exit_code == 1
    assert json.loads(result.stdout)["error"]["code"] == "verification_required"
    assert "private-value" not in result.output
    poll.assert_called_once()
    assert not cookies.get_cookie_path().exists()


def test_qr_timeout_stops_polling(monkeypatch):
    now = [0]
    monkeypatch.setattr(
        qr_login, "time", Mock(monotonic=lambda: now[0], sleep=lambda s: now.__setitem__(0, now[0] + s))
    )
    monkeypatch.setattr(qr_login, "_generate_a1", lambda: "fake")
    monkeypatch.setattr(_FakeQrClient, "check_qr_status", Mock(return_value={"codeStatus": 0}))
    result = CliRunner().invoke(cli, ["login", "--qrcode", "--timeout", "3", "--yaml"])
    assert result.exit_code == 1
    assert yaml.safe_load(result.stdout)["error"]["code"] == "timeout"
    assert now[0] == 3
    assert not cookies.get_cookie_path().exists()


def test_browser_completion_never_echoes_response_details():
    response = Mock(status=403, text=lambda: "private-value")
    with pytest.raises(XhsApiError, match="403") as exc:
        qr_login._raise_for_browser_response(response)
    assert "private-value" not in str(exc.value)


def test_atomic_failure_preserves_previous_account(monkeypatch, tmp_path):
    cookies.save_cookies({"a1": "previous"})
    monkeypatch.setattr(cookies.os, "replace", Mock(side_effect=OSError))
    result = CliRunner().invoke(cli, ["login", "--json"])
    assert json.loads(result.stdout)["error"]["code"] == "io_error"
    assert cookies.load_saved_cookies()["a1"] == "previous"
    assert list(tmp_path.iterdir()) == [cookies.get_cookie_path()]


def test_cookie_domain_boundary():
    values = [{"name": "a1", "value": "bad", "domain": host} for host in ("notxiaohongshu.com", "xiaohongshu.com.test")]
    assert qr_login._normalize_browser_cookies(values) == {}


@pytest.mark.parametrize("options", [[], ["--qrcode"]])
def test_logout_blocks_browser_fallback_until_verified_login(sandbox, options):
    runner = CliRunner()
    cookies.save_cookies({"a1": "previous"})
    assert runner.invoke(cli, ["logout"]).exit_code == 0
    assert not cookies.get_cookie_path().exists()
    for cmd in ("status", "whoami"):
        result = runner.invoke(cli, [cmd, "--json"])
        assert json.loads(result.stdout)["error"]["code"] == "not_authenticated"
    with pytest.raises(XhsApiError, match="signed out"):
        cookies.get_cookies(force_refresh=True)
    cookies.extract_browser_cookies.assert_not_called()
    sandbox.get_self_info.return_value = {"guest": True}
    assert runner.invoke(cli, ["login"]).exit_code == 1
    with pytest.raises(XhsApiError, match="signed out"):
        cookies.get_cookies()
    sandbox.get_self_info.return_value = PROFILE
    assert runner.invoke(cli, ["login", *options]).exit_code == 0
    assert cookies.get_cookies()[0] == "saved"


@pytest.mark.parametrize("outcome", ["verified", "mismatch", "challenge", "missing"])
def test_optional_browser_qr_verifies_confirmed_user(monkeypatch, outcome):
    """Exercise both response handlers without installing or launching a browser."""
    import sys
    from types import SimpleNamespace

    monkeypatch.setattr(qr_login, "_ensure_camoufox_ready", lambda: None)
    backend = MagicMock()
    monkeypatch.setitem(sys.modules, "camoufox.sync_api", SimpleNamespace(Camoufox=backend))
    page = backend.return_value.__enter__.return_value.new_page.return_value
    page.context.cookies.return_value = [
        {"domain": ".xiaohongshu.com", "name": name, "value": "demo"}
        for name in ("a1", "webId")
    ]
    base = "https://edith.xiaohongshu.com"

    def response(path, method, data):
        return Mock(
            url=base + path, status=200, request=Mock(method=method), json=Mock(return_value={"data": data})
        )

    created = response(qr_login.QR_CREATE_ENDPOINT, "POST", {"url": "https://example.invalid/qr"})
    done = response(qr_login.QR_STATUS_ENDPOINT, "GET", {"login_info": {"session": "private-value"}})
    if outcome == "challenge":
        done.status = 461
        done.headers = {"verifyuuid": "private-value"}
    events = iter([created, done])

    def watch(predicate, *, timeout):
        event = next(events)
        assert predicate(event)
        assert not predicate(Mock(url="https://example.org" + event.url.removeprefix(base)))
        assert timeout in (20_000, 30_000)
        return MagicMock(__enter__=Mock(return_value=SimpleNamespace(value=event)))

    def open_page(url, **kwargs):
        assert url == qr_login.LOGIN_URL
        handler = page.on.call_args.args[1]
        for code in (1, 1, 2):
            info = {"codeStatus": code}
            if outcome != "missing":
                info["userId"] = "wrong" if outcome == "mismatch" else PROFILE["user_id"]
            handler(response(qr_login.QR_USERINFO_ENDPOINT, "POST", info))

    page.goto.side_effect = open_page
    page.expect_response.side_effect = watch
    cookies.save_cookies({"a1": "previous"})
    result = CliRunner().invoke(cli, ["login", "--qrcode", "--timeout", "30", "--json"])
    assert "private-value" not in result.output
    assert result.stderr.count("Scanned!") == 1, result.output
    if outcome == "verified":
        assert result.exit_code == 0, result.output
        assert json.loads(result.stdout)["data"]["user"]["id"] == PROFILE["user_id"]
        assert cookies.load_saved_cookies()["web_session"] == "private-value"
    else:
        assert result.exit_code == 1, result.output
        code = "verification_required" if outcome == "challenge" else "not_authenticated"
        assert json.loads(result.stdout)["error"]["code"] == code
        assert cookies.load_saved_cookies()["a1"] == "previous"
    backend.return_value.__exit__.assert_called_once()


def test_login_rejects_unsanitized_upstream_error(sandbox):
    sandbox.get_self_info.side_effect = XhsApiError("Non-JSON response: private-value")
    result = CliRunner().invoke(cli, ["-v", "login", "--json"])
    assert result.exit_code == 1
    assert json.loads(result.stdout)["error"]["code"] == "api_error"
    assert "private-value" not in result.output
    assert not cookies.get_cookie_path().exists()


def test_verification_saves_final_session(monkeypatch):
    def verified(self):
        self.cookies["web_session"] = "updated-session"
        return PROFILE

    monkeypatch.setattr(_FakeQrClient, "get_self_info", verified)
    result = CliRunner().invoke(cli, ["login", "--qrcode", "--json"])
    assert result.exit_code == 0, result.output
    assert cookies.load_saved_cookies()["web_session"] == "updated-session"
    assert "updated-session" not in result.output


def test_cancel_real_prompt_keeps_yaml_parseable(monkeypatch):
    """Click can write a trailing prompt space to stdout, shifting the first YAML key."""
    monkeypatch.setattr(auth, "sys", Mock(stdin=Mock(isatty=lambda: True)))
    monkeypatch.setattr(auth.webbrowser, "open_new_tab", Mock(return_value=True))
    result = CliRunner().invoke(cli, ["login", "--browser", "--yaml"], input="n\n")
    assert result.exit_code == 1, result.output
    assert result.stdout == result.stdout.lstrip()
    assert yaml.safe_load(result.stdout)["ok"] is False
    assert "[Y/n]" in result.stderr
