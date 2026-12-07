"""Consistent pseudonyms for usernames, without storing real names anywhere.

pseudonym = "user-" + first 12 hex chars of HMAC-SHA256(key, "user\\0" + name).
The key is 32+ random bytes, hex-encoded in a root-only file on mon1
(/etc/watchstander/pseudonym.key). Same key + same name = same pseudonym, across runs and
across the config and the logs. No mapping table is kept. Without the key a pseudonym
cannot be checked against a guessed name; changing the key changes every pseudonym.
"""

from __future__ import annotations

import hashlib
import hmac
from pathlib import Path

from ..common import CollectorError, read_secret

MIN_KEY_BYTES = 32


class Pseudonymizer:
    def __init__(self, key: bytes) -> None:
        if len(key) < MIN_KEY_BYTES:
            raise CollectorError("pseudonym-key")
        self.__key = key

    def __repr__(self) -> str:
        return "Pseudonymizer(<key hidden>)"

    @classmethod
    def from_file(cls, path: str | Path) -> Pseudonymizer:
        text = read_secret(path).strip()
        try:
            key = bytes.fromhex(text)
        except ValueError as exc:
            raise CollectorError("pseudonym-key") from exc
        return cls(key)

    def user(self, name: str) -> str:
        msg = b"user\0" + name.encode("utf-8")
        return "user-" + hmac.new(self.__key, msg, hashlib.sha256).hexdigest()[:12]
