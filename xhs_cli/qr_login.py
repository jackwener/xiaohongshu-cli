"""QR code login for Xiaohongshu.

Supports two backends:
1. Browser-assisted login via Camoufox.  The browser performs the real
   QR completion flow, while the CLI renders the QR code in the terminal
   from the browser's ``qrcode/create`` response and exports cookies after
   login succeeds.
2. Legacy pure-HTTP login flow.  This remains as a fallback when the
   browser backend is unavailable.
"""

from __future__ import annotations

import logging
import os
import random
import sys
import time
from collections.abc import Callable, Iterable, Mapping
from typing import Any
from urllib.parse import urlsplit

import click

from .client import XhsClient
from .cookies import save_cookies
from .exceptions import LoginError, NeedVerifyError, XhsApiError
from .login import verify_login

logger = logging.getLogger(__name__)

LOGIN_URL = "https://www.xiaohongshu.com/login"
QR_CREATE_ENDPOINT = "/api/sns/web/v1/login/qrcode/create"
QR_USERINFO_ENDPOINT = "/api/qrcode/userinfo"
QR_STATUS_ENDPOINT = "/api/sns/web/v1/login/qrcode/status"

# QR code status values
QR_WAITING = 0      # Waiting for scan
QR_SCANNED = 1      # Scanned, awaiting confirmation
QR_CONFIRMED = 2    # Login confirmed

# Poll config
POLL_INTERVAL_S = 2.0
POLL_TIMEOUT_S = 240  # 4 minutes
BROWSER_EXPORT_COOKIE_NAMES = (
    "a1",
    "webId",
    "web_session",
    "web_session_sec",
    "id_token",
    "websectiga",
    "sec_poison_id",
    "xsecappid",
    "gid",
    "abRequestId",
    "webBuild",
    "loadts",
)


class BrowserQrLoginUnavailable(XhsApiError):
    """Raised when the browser-assisted QR backend cannot be started."""


def _emit_status(on_status: Callable[[str], None] | None, msg: str) -> None:
    """Send a status message to the callback or stderr."""
    if on_status:
        on_status(msg)
    else:
        click.echo(msg, err=True)


def _apply_session_cookies(client: XhsClient, payload: dict[str, Any]) -> None:
    """Persist any session cookies returned by the QR login endpoints."""
    login_info = payload.get("login_info", {})
    if not isinstance(login_info, dict):
        login_info = {}
    session = payload.get("session") or login_info.get("session", "")
    secure_session = payload.get("secure_session") or login_info.get("secure_session", "")
    if session:
        client.cookies["web_session"] = str(session)
    if secure_session:
        client.cookies["web_session_sec"] = str(secure_session)


def _build_saved_cookies(a1: str, webid: str, payload: dict[str, Any]) -> dict[str, str]:
    """Build the cookie payload persisted after QR login succeeds."""
    login_info = payload.get("login_info", {})
    if not isinstance(login_info, dict):
        login_info = {}
    session = payload.get("session") or login_info.get("session") or payload.get("web_session", "")
    secure_session = (
        payload.get("secure_session")
        or login_info.get("secure_session")
        or payload.get("web_session_sec", "")
    )
    cookies = {
        "a1": a1,
        "webId": webid,
    }
    if session:
        cookies["web_session"] = str(session)
    if secure_session:
        cookies["web_session_sec"] = str(secure_session)
    return cookies


def _normalize_browser_cookies(raw_cookies: Iterable[Mapping[str, Any]]) -> dict[str, str]:
    """Convert Playwright cookies into the local persisted cookie shape."""
    cookies: dict[str, str] = {}
    for entry in raw_cookies:
        name = entry.get("name")
        value = entry.get("value")
        domain = entry.get("domain", "")
        if not isinstance(name, str) or not isinstance(value, str):
            continue
        if name not in BROWSER_EXPORT_COOKIE_NAMES:
            continue
        if not isinstance(domain, str) or not (domain == "xiaohongshu.com" or domain.endswith(".xiaohongshu.com")):
            continue
        cookies[name] = value
    return cookies


def _unwrap_browser_response_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Return the inner `data` payload when browser responses use the common envelope."""
    data = payload.get("data")
    if isinstance(data, dict):
        return data
    return payload


def _login_response(response: Any, endpoint: str, method: str) -> bool:
    """Limit the optional browser flow to first-party HTTPS responses."""
    url = urlsplit(response.url)
    return (
        url.scheme == "https" and url.hostname is not None
        and (url.hostname == "xiaohongshu.com" or url.hostname.endswith(".xiaohongshu.com"))
        and url.path == endpoint and response.request.method == method
    )


def _browser_response_payload(response: Any) -> dict[str, Any]:
    """Decode a browser response body as JSON and unwrap the common envelope."""
    try:
        data = response.json()
    except Exception:
        raise LoginError("Unexpected browser response during sign-in.") from None
    if not isinstance(data, dict):
        raise LoginError("Unexpected browser response during sign-in.")
    return _unwrap_browser_response_payload(data)


def _raise_for_browser_response(response: Any) -> None:
    """Map browser QR completion failures onto the same domain errors as the HTTP client."""
    status = getattr(response, "status", None)
    if status in (461, 471):
        raise NeedVerifyError(
            verify_type=response.headers.get("verifytype", "unknown"),
            verify_uuid=response.headers.get("verifyuuid", "unknown"),
        )
    if status and status >= 400:
        raise LoginError(f"Browser-assisted QR completion failed (HTTP {status}).")


def _resolved_user_id(info: dict[str, object]) -> str:
    """Extract the current user ID from activate/self payloads."""
    if not isinstance(info, dict):
        return ""
    login_info = info.get("login_info")
    if isinstance(login_info, dict) and login_info.get("user_id"):
        return str(login_info["user_id"])
    basic = info.get("basic_info", info)
    if isinstance(basic, dict) and basic.get("user_id"):
        return str(basic["user_id"])
    if info.get("user_id"):
        return str(info["user_id"])
    if info.get("userid"):
        return str(info["userid"])
    return ""


def _generate_a1() -> str:
    """Generate a fresh a1 cookie value (52 hex chars with embedded timestamp)."""
    prefix = "".join(random.choices("0123456789abcdef", k=24))
    ts = str(int(time.time() * 1000))
    suffix = "".join(random.choices("0123456789abcdef", k=15))
    return prefix + ts + suffix


def _generate_webid() -> str:
    """Generate a webId cookie value (32 hex chars)."""
    return "".join(random.choices("0123456789abcdef", k=32))


def _render_qr_half_blocks(matrix: list[list[bool]]) -> str:
    """Render QR matrix using half-block characters (▀▄█ and space)."""
    if not matrix:
        return ""

    size = len(matrix)
    lines: list[str] = []

    for row_idx in range(0, size, 2):
        line = ""
        for col_idx in range(size):
            top = matrix[row_idx][col_idx]
            bot = matrix[row_idx + 1][col_idx] if row_idx + 1 < size else False

            if top and bot:
                line += "█"
            elif top and not bot:
                line += "▀"
            elif not top and bot:
                line += "▄"
            else:
                line += " "

        lines.append(line)

    return "\n".join(lines)


def _display_qr_in_terminal(data: str) -> bool:
    """Display *data* as a QR code in the terminal.  Returns True on success."""
    try:
        import qrcode  # type: ignore[import-untyped]
    except ImportError:
        return False

    qr = qrcode.QRCode(border=4)
    qr.add_data(data)
    qr.make(fit=True)

    modules = qr.get_matrix()
    click.echo(_render_qr_half_blocks(modules), err=True)
    return True


def _ensure_camoufox_ready() -> None:
    """Validate that the Camoufox package and browser binary are available."""
    if sys.platform.startswith("linux") and not (os.getenv("DISPLAY") or os.getenv("WAYLAND_DISPLAY")):
        raise BrowserQrLoginUnavailable("No graphical display available.")
    try:
        from camoufox.pkgman import camoufox_path

        camoufox_path(download_if_missing=False)
    except Exception as exc:
        raise BrowserQrLoginUnavailable("Optional browser runtime is unavailable.") from exc


def _browser_assisted_qrcode_login(
    *,
    on_status: Callable[[str], None] | None = None,
    timeout_s: int = POLL_TIMEOUT_S,
    on_verified: Callable[[dict[str, object]], None] | None = None,
) -> dict[str, str]:
    """Log in by letting a real browser complete the QR flow, then export cookies."""
    _ensure_camoufox_ready()

    try:
        from camoufox.sync_api import Camoufox
    except ImportError as exc:
        raise BrowserQrLoginUnavailable(
            "Camoufox sync API is unavailable in the current environment."
        ) from exc

    state = {"last_status": -1}
    confirmed_id = ""

    _emit_status(on_status, "🔑 Starting browser-assisted QR login...")

    with Camoufox(headless=False) as browser:
        page = browser.new_page()

        def _handle_response(response) -> None:
            nonlocal confirmed_id
            if not _login_response(response, QR_USERINFO_ENDPOINT, "POST"):
                return
            try:
                payload = _unwrap_browser_response_payload(response.json())
            except Exception:
                logger.debug("Unable to parse QR poll response")
                return

            try:
                code_status = int(payload.get("codeStatus", -1))
            except (TypeError, ValueError):
                return
            if code_status == state["last_status"]:
                return
            state["last_status"] = code_status

            if code_status == QR_SCANNED:
                _emit_status(on_status, "📲 Scanned! Waiting for confirmation...")
            elif code_status == QR_CONFIRMED:
                confirmed_id = str(payload.get("userId") or "")
                _emit_status(on_status, "Scan confirmed. Verifying account…")

        page.on("response", _handle_response)

        try:
            with page.expect_response(
                lambda response: _login_response(response, QR_CREATE_ENDPOINT, "POST"),
                timeout=20_000,
            ) as qr_response_info:
                page.goto(LOGIN_URL, wait_until="domcontentloaded")
        except Exception as exc:
            raise LoginError("Failed to load Xiaohongshu login page in Camoufox.") from exc

        _raise_for_browser_response(qr_response_info.value)
        qr_payload = _browser_response_payload(qr_response_info.value)
        qr_url = str(qr_payload.get("url", "")).strip()
        if not qr_url:
            raise LoginError("No QR code was provided by the login page.")

        _emit_status(on_status, "\n📱 Scan the QR code below with the Xiaohongshu app:\n")
        if not _display_qr_in_terminal(qr_url):
            raise LoginError("Unable to render the QR code. Try xhs login --browser.")
        _emit_status(on_status, "\n⏳ Waiting for QR code scan...")

        try:
            with page.expect_response(
                lambda response: _login_response(response, QR_STATUS_ENDPOINT, "GET"),
                timeout=timeout_s * 1000,
            ) as completion_info:
                pass
        except Exception as exc:
            raise LoginError("Browser QR login timed out or was closed.", code="timeout") from exc

        _raise_for_browser_response(completion_info.value)
        completion_data = _browser_response_payload(completion_info.value)
        login_info = completion_data.get("login_info", {})
        if not isinstance(login_info, dict):
            login_info = {}

        cookies = _normalize_browser_cookies(page.context.cookies())
        session = login_info.get("session")
        secure_session = login_info.get("secure_session")
        if isinstance(session, str) and session:
            cookies["web_session"] = session
        if isinstance(secure_session, str) and secure_session:
            cookies["web_session_sec"] = secure_session

        required = ("a1", "webId", "web_session")
        missing = [name for name in required if not cookies.get(name)]
        if missing:
            raise LoginError(
                "Browser-assisted QR login succeeded, but exported cookies were incomplete: "
                f"missing={', '.join(missing)}"
            )

        expected_id = confirmed_id or _resolved_user_id(completion_data)
        if not expected_id:
            raise LoginError("No account confirmed this QR code.", code="not_authenticated")
        with XhsClient(cookies) as client:
            user = verify_login(client, expected_id=expected_id)
        save_cookies(cookies)
        if on_verified:
            on_verified(user)
        return cookies


def _http_qrcode_login(
    *,
    on_status: Callable[[str], None] | None = None,
    timeout_s: int = POLL_TIMEOUT_S,
    on_verified: Callable[[dict[str, object]], None] | None = None,
) -> dict[str, str]:
    """Run the legacy pure-HTTP QR login flow."""
    a1 = _generate_a1()
    webid = _generate_webid()
    tmp_cookies = {"a1": a1, "webId": webid}

    _emit_status(on_status, "🔑 Starting QR code login...")

    with XhsClient(tmp_cookies, request_delay=0) as client:
        try:
            activate_data = client.login_activate()
            _apply_session_cookies(client, activate_data)
        except NeedVerifyError:
            raise
        except XhsApiError:
            logger.debug("Initial activation unavailable")

        qr_data = client.create_qr_login()
        qr_id = qr_data["qr_id"]
        code = qr_data["code"]
        qr_url = qr_data["url"]

        _emit_status(on_status, "\n📱 Scan the QR code below with the Xiaohongshu app:\n")
        if not _display_qr_in_terminal(qr_url):
            raise LoginError("Unable to render the QR code. Try xhs login --browser.")
        _emit_status(on_status, "\n⏳ Waiting for QR code scan...")

        deadline = time.monotonic() + timeout_s
        last_status = -1
        consecutive_errors = 0

        while time.monotonic() < deadline:
            time.sleep(max(0, min(POLL_INTERVAL_S, deadline - time.monotonic())))
            if time.monotonic() >= deadline:
                break

            try:
                status_data = client.check_qr_status(qr_id, code)
            except NeedVerifyError:
                raise
            except XhsApiError:
                logger.debug("QR status check failed")
                consecutive_errors += 1
                if consecutive_errors >= 3:
                    raise LoginError("QR status polling failed repeatedly.") from None
                continue
            else:
                consecutive_errors = 0

            code_status = status_data.get("codeStatus", -1)

            if code_status != last_status:
                last_status = code_status
                if code_status == QR_SCANNED:
                    _emit_status(on_status, "📲 Scanned! Waiting for confirmation...")
                elif code_status == QR_CONFIRMED:
                    _emit_status(on_status, "Scan confirmed. Verifying account…")

            if code_status == QR_CONFIRMED:
                confirmed_user_id = status_data.get("userId", "")
                if not confirmed_user_id:
                    raise LoginError("QR login confirmed but no confirmed userId was returned.")

                completion_data = client.complete_qr_login(qr_id, code)
                _apply_session_cookies(client, completion_data)
                user = verify_login(client, expected_id=str(confirmed_user_id))
                # Identity verification can refresh the session in the response.
                cookies = _build_saved_cookies(a1, webid, client.cookies)
                if not cookies.get("web_session"):
                    raise LoginError("The phone confirmation did not produce a session.", code="not_authenticated")
                save_cookies(cookies)
                if on_verified:
                    on_verified(user)
                return cookies

    raise LoginError(f"QR login timed out after {timeout_s} seconds.", code="timeout")


def qrcode_login(
    *,
    on_status: Callable[[str], None] | None = None,
    timeout_s: int = POLL_TIMEOUT_S,
    on_verified: Callable[[dict[str, object]], None] | None = None,
    prefer_browser_assisted: bool = False,
) -> dict[str, str]:
    """Run the QR code login flow."""
    if prefer_browser_assisted:
        try:
            return _browser_assisted_qrcode_login(on_status=on_status, timeout_s=timeout_s, on_verified=on_verified)
        except BrowserQrLoginUnavailable as exc:
            logger.info("Browser-assisted QR login unavailable, using terminal-only flow: %s", exc)

    return _http_qrcode_login(on_status=on_status, timeout_s=timeout_s, on_verified=on_verified)
