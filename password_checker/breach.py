"""Breach check against Pwned Passwords without sending the password.

The API uses k-anonymity: we SHA-1 the password locally, send only the
first five hex characters of the hash, and receive every hash suffix that
starts with those five characters. The service never learns the password
or the full hash, so it cannot log what we asked about.
"""

from __future__ import annotations

import hashlib
import urllib.error
import urllib.request
from dataclasses import dataclass

from .strength import load_common_passwords

API_URL = "https://api.pwnedpasswords.com/range/{prefix}"
USER_AGENT = (
    "password-breach-checker/1.0 "
    "(+https://github.com/ramakrishnareddy9012/password-breach-checker)"
)


def sha1_hex(password: str) -> str:
    """Uppercase SHA-1 of the password, as the API expects."""
    return hashlib.sha1(password.encode("utf-8")).hexdigest().upper()


def split_hash(digest: str) -> tuple[str, str]:
    """Split a hash into the 5-character prefix we send and the suffix we match."""
    return digest[:5], digest[5:]


def parse_range_response(body: str, suffix: str) -> int:
    """Return how many breaches contain this hash suffix (0 when absent)."""
    for line in body.splitlines():
        parts = line.strip().split(":")
        if len(parts) != 2:
            continue
        if parts[0].upper() == suffix.upper():
            return int(parts[1])
    return 0


@dataclass
class BreachResult:
    checked: bool
    count: int
    source: str
    error: str | None = None

    @property
    def breached(self) -> bool:
        return self.count > 0


def check_online(password: str, timeout: float = 10.0, opener=None) -> BreachResult:
    """Query the Pwned Passwords range API. Sends only the hash prefix."""
    prefix, suffix = split_hash(sha1_hex(password))
    request = urllib.request.Request(
        API_URL.format(prefix=prefix),
        headers={"User-Agent": USER_AGENT, "Add-Padding": "true"},
    )
    open_fn = opener or urllib.request.urlopen
    try:
        with open_fn(request, timeout=timeout) as response:
            body = response.read().decode("utf-8", errors="replace")
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        return BreachResult(False, 0, "hibp", f"network error: {exc}")
    return BreachResult(True, parse_range_response(body, suffix), "hibp")


def check_offline(password: str, common: frozenset[str] | None = None) -> BreachResult:
    """Fallback when the network is unavailable: check the bundled list only.

    This is a much smaller sample of leaked passwords, so a clean result
    here is weak evidence. The count is reported as 1 because the bundled
    list carries no per-password breach counts.
    """
    common = load_common_passwords() if common is None else common
    if password.lower() in common:
        return BreachResult(True, 1, "offline")
    return BreachResult(True, 0, "offline")


def check_password(
    password: str,
    allow_network: bool = True,
    timeout: float = 10.0,
    opener=None,
) -> BreachResult:
    """Check a password online, falling back to the offline list."""
    if not allow_network:
        return check_offline(password)
    result = check_online(password, timeout=timeout, opener=opener)
    if result.checked:
        return result
    fallback = check_offline(password)
    fallback.error = result.error
    return fallback
