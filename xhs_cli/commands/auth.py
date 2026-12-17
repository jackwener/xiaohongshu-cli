"""Authentication commands: login, status, logout."""

from __future__ import annotations

import sys
import webbrowser
from contextlib import redirect_stdout

import click

from ..client import XhsClient
from ..cookies import clear_cookies, get_cookies, save_cookies
from ..error_codes import error_code_for_exception
from ..exceptions import LoginError, NeedVerifyError, NoCookieError, XhsApiError
from ..formatter import (
    console,
    maybe_print_structured,
    print_success,
    render_user_info,
    resolve_output_format,
    success_payload,
)
from ..login import authenticated_user, verify_login
from ._common import exit_for_error, handle_errors, run_client_action, structured_output_options


def _emit_payload(data: dict[str, object], *, as_json: bool, as_yaml: bool) -> bool:
    """Emit a structured success payload when requested."""
    return maybe_print_structured(success_payload(data), as_json=as_json, as_yaml=as_yaml)


def _print_login_success(user: dict[str, object]) -> None:
    """Print a concise login success message."""
    print_success(f"Logged in as: {user['nickname']} (ID: {user['red_id']})")


def _print_status_summary(user: dict[str, object]) -> None:
    """Render a short authenticated-user summary."""
    console.print("[bold green]✓ Logged in[/bold green]")
    console.print(f"  昵称: [bold]{user['nickname']}[/bold]")
    if user["red_id"]:
        console.print(f"  小红书号: {user['red_id']}")
    if user["ip_location"]:
        console.print(f"  IP 属地: {user['ip_location']}")
    if user["desc"]:
        console.print(f"  简介: {user['desc']}")


def _open_login_page() -> None:
    from ..qr_login import LOGIN_URL

    if not sys.stdin.isatty():
        raise LoginError("Browser login requires a terminal. Try xhs login --qrcode.", code="invalid_input")
    try:
        opened = webbrowser.open_new_tab(LOGIN_URL)
    except (OSError, webbrowser.Error):
        opened = False
    if not opened:
        raise LoginError("Cannot open a browser. Try xhs login --qrcode.", code="browser_unavailable")
    # Keep the last prompt character out of structured output, too.
    with redirect_stdout(sys.stderr):
        confirmed = click.confirm(
            "Finish signing in to Xiaohongshu. Verify and save this browser account now?", default=True, err=True
        )
    if not confirmed:
        raise LoginError("Login cancelled.", code="cancelled")


@click.command()
@click.option("--cookie-source", help="Local browser to check (default: auto).")
@click.option("--browser", is_flag=True, help="Open Xiaohongshu in the system browser and confirm in the terminal.")
@click.option("--qrcode", is_flag=True, help="Show a QR code in the terminal and wait for phone confirmation.")
@click.option("--timeout", type=click.IntRange(1, 900), help="Seconds to wait for QR confirmation (default: 240).")
@structured_output_options
@click.pass_context
def login(
    ctx, cookie_source: str | None, browser: bool, qrcode: bool, timeout: int | None, as_json: bool, as_yaml: bool
):
    """Verify an existing browser login or sign in interactively."""
    resolve_output_format(as_json=as_json, as_yaml=as_yaml)
    source = cookie_source or ctx.obj.get("cookie_source", "auto")

    def _login() -> None:
        if qrcode and (browser or cookie_source or source != "auto"):
            raise LoginError("Use --qrcode without --browser or --cookie-source.", code="invalid_input")
        if timeout is not None and not qrcode:
            raise LoginError("--timeout requires --qrcode.", code="invalid_input")

        user: dict[str, object] = {}
        try:
            if qrcode:
                from ..qr_login import POLL_TIMEOUT_S, qrcode_login

                qrcode_login(
                    prefer_browser_assisted=True,
                    timeout_s=timeout or POLL_TIMEOUT_S,
                    on_verified=user.update,
                )
                if not user:
                    raise LoginError("No verified QR login.", code="not_authenticated")
            else:
                if browser:
                    _open_login_page()
                _, cookies = get_cookies(source, force_refresh=True, persist=False)
                with XhsClient(cookies) as client:
                    user = verify_login(client)
                save_cookies(cookies)
        except (click.Abort, KeyboardInterrupt):
            raise LoginError("Login cancelled.", code="cancelled") from None
        except NeedVerifyError:
            raise LoginError(
                "Complete verification on Xiaohongshu, then retry.", code="verification_required"
            ) from None
        except (LoginError, NoCookieError):
            raise
        except XhsApiError as exc:
            # HTTP errors may contain an entire response body or a one-time URL.
            raise LoginError(
                "Xiaohongshu could not verify the login. Try xhs login --browser.",
                code=error_code_for_exception(exc),
            ) from None
        except OSError:
            raise LoginError("Unable to access the local login files.", code="io_error") from None
        except Exception:
            raise LoginError("Could not complete sign-in. Try xhs login --browser.") from None

        data: dict[str, object] = {"authenticated": True, "method": "qrcode" if qrcode else "browser", "user": user}
        if not _emit_payload(data, as_json=as_json, as_yaml=as_yaml):
            _print_login_success(user)

    handle_errors(_login, as_json=as_json, as_yaml=as_yaml, prefix="Login failed")


@click.command()
@structured_output_options
@click.pass_context
def status(ctx, as_json: bool, as_yaml: bool):
    """Check current login status and user info."""

    def _show_status() -> None:
        info = run_client_action(ctx, lambda client: client.get_self_info())
        user = authenticated_user(info)

        if not _emit_payload({"authenticated": True, "user": user}, as_json=as_json, as_yaml=as_yaml):
            _print_status_summary(user)

    handle_errors(_show_status, as_json=as_json, as_yaml=as_yaml, prefix="Status check failed")


@click.command()
@structured_output_options
@click.pass_context
def logout(ctx, as_json: bool, as_yaml: bool):
    """Clear saved cookies and log out."""
    resolve_output_format(as_json=as_json, as_yaml=as_yaml)
    try:
        clear_cookies()
    except OSError:
        exit_for_error(
            XhsApiError("Unable to clear the local login files.", code="io_error"), as_json=as_json, as_yaml=as_yaml
        )
    if not _emit_payload({"logged_out": True}, as_json=as_json, as_yaml=as_yaml):
        print_success("CLI login cleared. Your browser stays signed in.")


@click.command()
@structured_output_options
@click.pass_context
def whoami(ctx, as_json: bool, as_yaml: bool):
    """Show detailed profile of current user (level, fans, likes)."""

    def _show_profile() -> None:
        info = run_client_action(ctx, lambda client: client.get_self_info())
        user = authenticated_user(info)

        if not _emit_payload({"user": user}, as_json=as_json, as_yaml=as_yaml):
            render_user_info(info)

    handle_errors(_show_profile, as_json=as_json, as_yaml=as_yaml, prefix="Failed to get profile")
