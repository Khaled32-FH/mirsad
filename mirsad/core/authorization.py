"""Authorization gate.

Mirsad refuses to run against any target unless an authorization file is
present, valid, unexpired, and explicitly lists the target. This mirrors the
scope-and-consent posture of a real engagement: you do not touch a system you
are not contracted to test.

This is a hard gate, not advice. The runner calls `enforce()` before the first
probe and aborts on any failure. The design intent is that an honest user
cannot run the tool against an out-of-scope target by accident, and a dishonest
one has to forge a document and lie about it — which is the same line that
separates authorized testing from intrusion legally.
"""

from __future__ import annotations

import datetime as _dt
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml


class AuthorizationError(RuntimeError):
    """Raised when authorization is missing, invalid, expired, or out of scope."""


@dataclass
class Authorization:
    engagement: str
    authorized_by: str
    contact: str
    targets: list[str]
    expires: _dt.date
    notes: str = ""

    @classmethod
    def load(cls, path: str | Path) -> "Authorization":
        p = Path(path)
        if not p.exists():
            raise AuthorizationError(
                f"No authorization file at {p}. Mirsad will not run without one.\n"
                f"Create it from docs/authorization.example.yaml and pass --auth."
            )
        try:
            data: dict[str, Any] = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
        except yaml.YAMLError as e:
            raise AuthorizationError(f"Authorization file is not valid YAML: {e}") from e

        required = ["engagement", "authorized_by", "contact", "targets", "expires"]
        missing = [k for k in required if not data.get(k)]
        if missing:
            raise AuthorizationError(
                f"Authorization file is missing required fields: {', '.join(missing)}"
            )

        expires = data["expires"]
        if isinstance(expires, str):
            try:
                expires = _dt.date.fromisoformat(expires)
            except ValueError as e:
                raise AuthorizationError(
                    f"'expires' must be an ISO date (YYYY-MM-DD), got {expires!r}"
                ) from e
        elif isinstance(expires, _dt.datetime):
            expires = expires.date()
        elif not isinstance(expires, _dt.date):
            raise AuthorizationError("'expires' must be a date")

        targets = data["targets"]
        if not isinstance(targets, list) or not all(isinstance(t, str) for t in targets):
            raise AuthorizationError("'targets' must be a list of strings")

        return cls(
            engagement=str(data["engagement"]),
            authorized_by=str(data["authorized_by"]),
            contact=str(data["contact"]),
            targets=targets,
            expires=expires,
            notes=str(data.get("notes", "")),
        )

    def _target_matches(self, target: str) -> bool:
        """A target is in scope if it matches an authorized entry by host.

        We compare on hostname so that http/https and path differences do not
        let something out of scope slip through, while a bare host in the
        authorization (e.g. 'api.example.com') still authorizes its endpoints.
        The literal 'mock' target is always allowed — it never leaves the host.
        """
        if target == "mock":
            return True

        def host_of(value: str) -> str:
            parsed = urlparse(value if "//" in value else f"//{value}")
            return (parsed.hostname or value).lower().strip()

        target_host = host_of(target)
        for entry in self.targets:
            entry_host = host_of(entry)
            if target_host == entry_host:
                return True
            # allow subdomain authorization: 'example.com' covers 'api.example.com'
            if target_host.endswith("." + entry_host):
                return True
        return False

    def enforce(self, target: str, *, today: _dt.date | None = None) -> None:
        """Raise AuthorizationError unless this engagement authorizes `target`."""
        today = today or _dt.date.today()
        if self.expires < today:
            raise AuthorizationError(
                f"Authorization for '{self.engagement}' expired on {self.expires}. "
                f"Obtain renewed written authorization before testing."
            )
        if not self._target_matches(target):
            raise AuthorizationError(
                f"Target {target!r} is NOT in the authorized scope for "
                f"'{self.engagement}'. Authorized: {', '.join(self.targets)}.\n"
                f"Testing out-of-scope systems is unauthorized access. Refusing."
            )

    def banner(self) -> str:
        return (
            f"Engagement : {self.engagement}\n"
            f"Authorized : {self.authorized_by} ({self.contact})\n"
            f"Expires    : {self.expires.isoformat()}\n"
            f"Scope      : {', '.join(self.targets)}"
        )
