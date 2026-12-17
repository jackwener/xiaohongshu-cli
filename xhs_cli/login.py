"""Identity checks shared by QR and locally confirmed browser sign-in."""

from __future__ import annotations

import time
from typing import Any

from .client import XhsClient
from .command_normalizers import normalize_xhs_user_payload
from .exceptions import LoginError


def authenticated_user(info: dict[str, Any]) -> dict[str, object]:
    """Reject guest and incomplete profiles, including nested guest flags."""
    user = normalize_xhs_user_payload(info if isinstance(info, dict) else {})
    account_id = user["id"]
    nickname = user["nickname"]
    if (
        user["guest"] or not isinstance(account_id, (str, int)) or isinstance(account_id, bool)
        or str(account_id).strip() in ("", "0") or not isinstance(nickname, str)
        or nickname.strip() in ("", "Unknown")
    ):
        raise LoginError("No signed-in account was verified. Run xhs login again.", code="not_authenticated")
    return user


def verify_login(client: XhsClient, *, expected_id: str = "") -> dict[str, object]:
    """Allow a brief guest phase, but never accept a different signed-in account."""
    for attempt in range(3):
        info = client.get_self_info()
        try:
            user = authenticated_user(info)
            break
        except LoginError:
            if attempt == 2:
                raise
            time.sleep(1)
    if expected_id and str(user["id"]) != expected_id:
        raise LoginError(
            "QR completion never returned the confirmed account. No login was saved.",
            code="not_authenticated",
        )
    return user
