"""Suppression file handling (§5.2, §8, §11).

A suppression is an accepted risk with an owner, a reason, and an expiry. An
entry that lacks any of the three is rejected: an anonymous, permanent
suppression is indistinguishable from a finding nobody looked at.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path

import yaml

from .errors import ConfigError
from .util import atomic_write

MIN_REASON = 20


@dataclass
class Suppression:
    rule_id: str
    path: str
    reason: str
    owner: str
    expires: str
    source: str = "config"


def file_path(config, root: Path) -> Path:
    configured = Path(str(config.get("suppressions.file", ".security-review-ignore.yaml")))
    return configured if configured.is_absolute() else root / configured


def _validate(
    rule_id: str,
    path: str,
    reason: str,
    owner: str,
    expires: str,
    *,
    maximum_days: int,
    today: date | None = None,
) -> Suppression:
    today = today or date.today()
    if not rule_id or rule_id != "*" and not (
        rule_id.startswith("SR-") and len(rule_id) == 7
    ):
        raise ConfigError("suppression_rule", f"invalid rule id {rule_id!r}")
    if not path:
        raise ConfigError("suppression_path", "path is required")
    if len(reason.strip()) < MIN_REASON:
        raise ConfigError(
            "suppression_reason", f"reason must be at least {MIN_REASON} characters"
        )
    if not owner.strip():
        raise ConfigError("suppression_owner", "owner is required")
    try:
        expiry = datetime.fromisoformat(expires).date()
    except ValueError as error:
        raise ConfigError("suppression_expiry", f"invalid expiry {expires!r}") from error
    if expiry < today:
        raise ConfigError("suppression_expiry", "expiry is in the past")
    if (expiry - today).days > maximum_days:
        raise ConfigError(
            "suppression_expiry",
            f"expiry exceeds suppressions.max_expiry_days ({maximum_days})",
        )
    return Suppression(rule_id, path, reason.strip(), owner.strip(), expiry.isoformat())


def load(config, root: Path) -> tuple[list[Suppression], list[dict]]:
    """Load and validate; an invalid entry is reported, never silently used."""
    path = file_path(config, root)
    if not path.is_file():
        return [], []
    document = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    entries = document.get("suppressions", []) if isinstance(document, dict) else []
    maximum = int(config.get("suppressions.max_expiry_days", 90))
    accepted: list[Suppression] = []
    errors: list[dict[str, str]] = []
    for index, entry in enumerate(entries):
        try:
            accepted.append(
                _validate(
                    str(entry["rule_id"]),
                    str(entry.get("path", "*")),
                    str(entry.get("reason", "")),
                    str(entry.get("owner", "")),
                    str(entry.get("expires", "")),
                    maximum_days=maximum,
                )
            )
        except (KeyError, ConfigError) as error:
            message = error.message if isinstance(error, ConfigError) else f"missing {error}"
            errors.append(
                {
                    "stage": "verify",
                    "code": "suppression_rejected",
                    "message": f"suppression[{index}]: {message}",
                }
            )
    return accepted, errors


def add(
    config,
    root: Path,
    *,
    rule_id: str,
    path: str,
    reason: str,
    owner: str,
    expires: str,
) -> Suppression:
    maximum = int(config.get("suppressions.max_expiry_days", 90))
    suppression = _validate(
        rule_id, path, reason, owner, expires, maximum_days=maximum
    )
    target = file_path(config, root)
    document = {}
    if target.is_file():
        document = yaml.safe_load(target.read_text(encoding="utf-8")) or {}
    entries = list(document.get("suppressions", []))
    entries.append(
        {
            "rule_id": suppression.rule_id,
            "path": suppression.path,
            "reason": suppression.reason,
            "owner": suppression.owner,
            "expires": suppression.expires,
        }
    )
    document["suppressions"] = entries
    atomic_write(target, yaml.safe_dump(document, sort_keys=False))
    return suppression


def listing(config, root: Path) -> list[dict]:
    """Return every entry, flagging expiry without dropping it from view."""
    target = file_path(config, root)
    if not target.is_file():
        return []
    document = yaml.safe_load(target.read_text(encoding="utf-8")) or {}
    today = date.today()
    rows: list[dict] = []
    for entry in document.get("suppressions", []):
        expires = str(entry.get("expires", ""))
        try:
            expired = datetime.fromisoformat(expires).date() < today
        except ValueError:
            expired = True
        rows.append(
            {
                "rule_id": str(entry.get("rule_id", "")),
                "path": str(entry.get("path", "")),
                "reason": str(entry.get("reason", "")),
                "owner": str(entry.get("owner", "")),
                "expires": expires,
                "expired": expired,
            }
        )
    return rows


def matches(suppression: Suppression, finding: dict) -> bool:
    import fnmatch

    if suppression.rule_id not in ("*", finding["rule_id"]):
        return False
    path = finding["location"]["file"]
    pattern = suppression.path
    return fnmatch.fnmatch(path, pattern) or fnmatch.fnmatch(
        path, pattern.replace("**/", "")
    )
