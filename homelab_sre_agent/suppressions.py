"""Known-noise suppressions, read from homelab-config.

Each entry must carry a reason and an expiry. An entry without them, or past
its expiry, is ignored, so a suppression can never hide an error forever.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

import yaml

LOGGER = logging.getLogger("homelab-sre-agent.suppressions")
MAX_DAYS = 90


@dataclass(frozen=True)
class Suppression:
    id: str
    service: str
    pattern: re.Pattern[str]
    reason: str
    expires: date

    def matches(self, service_name: str, line: str) -> bool:
        return self.service == service_name and self.pattern.search(line) is not None


def parse_suppressions(data: Any, today: date) -> tuple[list[Suppression], list[str]]:
    """Returns the active suppressions and one problem string per rejected entry."""
    entries = data.get("suppressions") if isinstance(data, dict) else None
    if entries is None:
        return [], []
    if not isinstance(entries, list):
        return [], ["suppressions must be a list"]
    active: list[Suppression] = []
    problems: list[str] = []
    for index, entry in enumerate(entries):
        label = f"suppressions[{index}]"
        if not isinstance(entry, dict):
            problems.append(f"{label}: must be a mapping")
            continue
        label = str(entry.get("id") or label)
        missing = [key for key in ("id", "service", "match", "reason", "expires") if not entry.get(key)]
        if missing:
            problems.append(f"{label}: missing {', '.join(missing)}")
            continue
        expires = entry["expires"]
        if isinstance(expires, str):
            try:
                expires = date.fromisoformat(expires)
            except ValueError:
                problems.append(f"{label}: expires must be an ISO date")
                continue
        if not isinstance(expires, date):
            problems.append(f"{label}: expires must be an ISO date")
            continue
        if expires < today:
            problems.append(f"{label}: expired on {expires.isoformat()}")
            continue
        if (expires - today).days > MAX_DAYS:
            problems.append(f"{label}: expires more than {MAX_DAYS} days out")
            continue
        try:
            pattern = re.compile(str(entry["match"]))
        except re.error as exc:
            problems.append(f"{label}: match is not a valid regular expression ({exc})")
            continue
        active.append(
            Suppression(
                id=str(entry["id"]),
                service=str(entry["service"]),
                pattern=pattern,
                reason=str(entry["reason"]),
                expires=expires,
            )
        )
    return active, problems


def load_suppressions(path: Path | None, today: date) -> list[Suppression]:
    if path is None or not path.is_file():
        return []
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        LOGGER.warning("Ignoring unreadable suppressions file %s: %s", path, exc)
        return []
    active, problems = parse_suppressions(data, today)
    for problem in problems:
        LOGGER.warning("Ignoring suppression %s", problem)
    return active
