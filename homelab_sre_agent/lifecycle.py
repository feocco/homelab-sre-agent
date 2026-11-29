"""Incident lifecycle states and the transitions audit trail.

Every state change writes one row to `transitions`. A row carries what the
actor saw (inputs), what it decided and why, what it did (actions, links) and
how it turned out, so a closed incident can be replayed as an eval case.
"""

from __future__ import annotations

import json
import logging
import re
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from .state import StateStore, format_dt, parse_dt

LOGGER = logging.getLogger("homelab-sre-agent.lifecycle")

NEW = "new"
TRIAGED = "triaged"
FIXING = "fixing"
VERIFYING = "verifying"
CLOSED = "closed"
REOPENED = "reopened"
STATES = (NEW, TRIAGED, FIXING, VERIFYING, CLOSED, REOPENED)
OPEN_STATES = (NEW, TRIAGED, FIXING, VERIFYING, REOPENED)
NEEDS_TRIAGE = (NEW, REOPENED)
DECISIONS = ("noise", "actionable")
FAMILY_TYPES = ("incident", "operational")

# Who may move an incident where. "closed" is allowed from any open state so a
# triager can close duplicates and stale families, always with a reason.
ALLOWED = {
    NEW: {TRIAGED, CLOSED},
    REOPENED: {TRIAGED, CLOSED},
    TRIAGED: {FIXING, VERIFYING, CLOSED, TRIAGED},
    FIXING: {VERIFYING, TRIAGED, CLOSED},
    VERIFYING: {CLOSED, REOPENED, FIXING},
    CLOSED: {REOPENED},
}

DEFAULT_QUIET_HOURS = 72
MIGRATIONS = (
    (
        1,
        """
        CREATE TABLE IF NOT EXISTS incident_lifecycle (
          family_type TEXT NOT NULL,
          fingerprint TEXT NOT NULL,
          service_name TEXT NOT NULL,
          state TEXT NOT NULL DEFAULT 'new',
          title TEXT NOT NULL DEFAULT '',
          decision TEXT,
          reason TEXT,
          state_changed_at TEXT NOT NULL,
          quiet_hours INTEGER,
          links_json TEXT NOT NULL DEFAULT '{}',
          PRIMARY KEY (family_type, fingerprint)
        );
        CREATE INDEX IF NOT EXISTS incident_lifecycle_state ON incident_lifecycle (state);
        CREATE TABLE IF NOT EXISTS transitions (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          family_type TEXT NOT NULL,
          fingerprint TEXT NOT NULL,
          service_name TEXT NOT NULL,
          from_state TEXT,
          to_state TEXT NOT NULL,
          at TEXT NOT NULL,
          actor TEXT NOT NULL,
          decision TEXT,
          reason TEXT NOT NULL,
          inputs_json TEXT NOT NULL DEFAULT '{}',
          actions_json TEXT NOT NULL DEFAULT '[]',
          links_json TEXT NOT NULL DEFAULT '{}',
          outcome TEXT,
          model TEXT,
          prompt_version TEXT
        );
        CREATE INDEX IF NOT EXISTS transitions_family ON transitions (family_type, fingerprint, id);
        """,
    ),
)


class TransitionError(ValueError):
    pass


@dataclass(frozen=True)
class Lifecycle:
    family_type: str
    fingerprint: str
    service_name: str
    state: str
    title: str
    decision: str | None
    reason: str | None
    state_changed_at: str
    quiet_hours: int | None
    links: dict[str, Any]


@dataclass(frozen=True)
class Transition:
    id: int
    family_type: str
    fingerprint: str
    service_name: str
    from_state: str | None
    to_state: str
    at: str
    actor: str
    decision: str | None
    reason: str
    inputs: dict[str, Any]
    actions: list[Any]
    links: dict[str, Any]
    outcome: str | None
    model: str | None
    prompt_version: str | None

    def as_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


class LifecycleStore:
    def __init__(self, state: StateStore) -> None:
        self.state = state
        self.connection = state.connection
        self._lock = state._lock
        self.migrate()
        self.refresh_titles()

    # Numbered, idempotent migrations. Before the first one that has not run,
    # copy the database to <name>.pre-migration-NNN.bak next to it.
    def migrate(self) -> None:
        with self._lock:
            self.connection.execute(
                "CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)"
            )
            applied = {row[0] for row in self.connection.execute("SELECT version FROM schema_migrations")}
            for version, script in MIGRATIONS:
                if version in applied:
                    continue
                self._backup(version)
                self.connection.executescript(script)
                self.connection.execute(
                    "INSERT INTO schema_migrations (version, applied_at) VALUES (?, datetime('now'))", (version,)
                )
                self.connection.commit()
                LOGGER.info("Applied lifecycle migration %03d", version)

    # Titles are derived from log lines, so re-deriving them is safe to repeat.
    # Rows backfilled before clean_title learned a rule pick it up on start.
    def refresh_titles(self) -> int:
        with self._lock:
            rows = self.connection.execute("SELECT family_type, fingerprint, title FROM incident_lifecycle").fetchall()
            changed = 0
            for family_type, fingerprint, title in rows:
                cleaned = clean_title(str(title or ""))
                if cleaned != title:
                    self.connection.execute(
                        "UPDATE incident_lifecycle SET title = ? WHERE family_type = ? AND fingerprint = ?",
                        (cleaned, family_type, fingerprint),
                    )
                    changed += 1
            self.connection.commit()
        if changed:
            LOGGER.info("Re-derived %d incident family titles", changed)
        return changed

    def _backup(self, version: int) -> None:
        path = Path(self.state.path)
        if not path.exists() or path.stat().st_size == 0:
            return
        target = path.with_name(f"{path.name}.pre-migration-{version:03d}.bak")
        if target.exists():
            return
        self.connection.commit()
        backup = sqlite3.connect(str(target))
        try:
            self.connection.backup(backup)
        finally:
            backup.close()
        LOGGER.info("Backed up %s to %s before migration %03d", path.name, target.name, version)

    def get(self, family_type: str, fingerprint: str) -> Lifecycle | None:
        with self._lock:
            row = self.connection.execute(
                LIFECYCLE_SELECT + " WHERE l.family_type = ? AND l.fingerprint = ?",
                (family_type, fingerprint),
            ).fetchone()
        return lifecycle_from_row(row)

    def list(self, *, states: tuple[str, ...] | None = None, limit: int = 500) -> list[Lifecycle]:
        query = LIFECYCLE_SELECT
        params: list[Any] = []
        if states:
            query += f" WHERE l.state IN ({','.join('?' for _ in states)})"
            params.extend(states)
        query += " ORDER BY l.state_changed_at DESC LIMIT ?"
        params.append(max(1, min(limit, 5000)))
        with self._lock:
            rows = self.connection.execute(query, params).fetchall()
        return [item for item in (lifecycle_from_row(row) for row in rows) if item is not None]

    def transitions(self, family_type: str, fingerprint: str) -> list[Transition]:
        with self._lock:
            rows = self.connection.execute(
                "SELECT * FROM transitions WHERE family_type = ? AND fingerprint = ? ORDER BY id",
                (family_type, fingerprint),
            ).fetchall()
        return [transition_from_row(row) for row in rows]

    def observe(
        self, *, family_type: str, fingerprint: str, service_name: str, title: str, now: datetime, line: str
    ) -> tuple[Lifecycle, bool]:
        """Records that a family was seen. Creates it as new, or reopens it when it
        recurs after verification or closing. Returns (lifecycle, needs_triage_now)."""
        with self._lock:
            current = self.get(family_type, fingerprint)
            if current is None:
                self.connection.execute(
                    "INSERT INTO incident_lifecycle (family_type, fingerprint, service_name, state, title, state_changed_at)"
                    " VALUES (?, ?, ?, ?, ?, ?)",
                    (family_type, fingerprint, service_name, NEW, title, format_dt(now)),
                )
                self._insert_transition(
                    family_type=family_type,
                    fingerprint=fingerprint,
                    service_name=service_name,
                    from_state=None,
                    to_state=NEW,
                    now=now,
                    actor="sre-agent",
                    decision=None,
                    reason="first observation",
                    inputs={"line": line},
                    actions=[],
                    links={},
                    outcome=None,
                    model=None,
                    prompt_version=None,
                )
                self.connection.commit()
                created = self.get(family_type, fingerprint)
                assert created is not None
                return created, True
            if current.title != title and title:
                self.connection.execute(
                    "UPDATE incident_lifecycle SET title = ? WHERE family_type = ? AND fingerprint = ?",
                    (title, family_type, fingerprint),
                )
                self.connection.commit()
            if current.state in (VERIFYING, CLOSED):
                reopened = self.transition(
                    family_type=family_type,
                    fingerprint=fingerprint,
                    to_state=REOPENED,
                    actor="sre-agent",
                    reason=f"recurred while {current.state}",
                    inputs={"line": line, "previous_decision": current.decision, "previous_reason": current.reason},
                    outcome="eval-case: fix did not hold"
                    if current.state == CLOSED
                    else "recurred during verification",
                    now=now,
                )
                return reopened, True
            refreshed = self.get(family_type, fingerprint)
            assert refreshed is not None
            return refreshed, False

    def transition(
        self,
        *,
        family_type: str,
        fingerprint: str,
        to_state: str,
        actor: str,
        reason: str,
        now: datetime,
        decision: str | None = None,
        inputs: dict[str, Any] | None = None,
        actions: list[Any] | None = None,
        links: dict[str, Any] | None = None,
        outcome: str | None = None,
        model: str | None = None,
        prompt_version: str | None = None,
        quiet_hours: int | None = None,
    ) -> Lifecycle:
        if to_state not in STATES:
            raise TransitionError(f"unknown state: {to_state}")
        if decision is not None and decision not in DECISIONS:
            raise TransitionError(f"decision must be one of {', '.join(DECISIONS)}")
        if not reason or not reason.strip():
            raise TransitionError("reason is required")
        if not actor or not actor.strip():
            raise TransitionError("actor is required")
        with self._lock:
            current = self.get(family_type, fingerprint)
            if current is None:
                raise TransitionError("incident family not found")
            if to_state not in ALLOWED.get(current.state, set()):
                raise TransitionError(f"cannot move from {current.state} to {to_state}")
            if to_state == TRIAGED and (decision or current.decision) is None:
                raise TransitionError("triaged needs a decision: noise or actionable")
            merged_links = {**current.links, **(links or {})}
            new_decision = decision if decision is not None else current.decision
            if to_state == REOPENED:
                new_decision = None
            self.connection.execute(
                """
                UPDATE incident_lifecycle
                SET state = ?, decision = ?, reason = ?, state_changed_at = ?, quiet_hours = ?, links_json = ?
                WHERE family_type = ? AND fingerprint = ?
                """,
                (
                    to_state,
                    new_decision,
                    reason.strip(),
                    format_dt(now),
                    quiet_hours if quiet_hours is not None else current.quiet_hours,
                    json.dumps(merged_links, sort_keys=True),
                    family_type,
                    fingerprint,
                ),
            )
            self._insert_transition(
                family_type=family_type,
                fingerprint=fingerprint,
                service_name=current.service_name,
                from_state=current.state,
                to_state=to_state,
                now=now,
                actor=actor.strip(),
                decision=decision,
                reason=reason.strip(),
                inputs=inputs or {},
                actions=actions or [],
                links=links or {},
                outcome=outcome,
                model=model,
                prompt_version=prompt_version,
            )
            self.connection.commit()
            updated = self.get(family_type, fingerprint)
            assert updated is not None
            return updated

    def backfill(self, now: datetime) -> int:
        """Adds a lifecycle row, state new, for every family recorded before the
        lifecycle existed. Existing rows are left alone."""
        added = 0
        with self._lock:
            incident_rows = self.connection.execute(
                """
                SELECT i.fingerprint, i.service_name,
                  (SELECT representative_line FROM incident_observations o
                   WHERE o.fingerprint = i.fingerprint ORDER BY o.id DESC LIMIT 1) AS line
                FROM incidents i
                LEFT JOIN incident_lifecycle l ON l.family_type = 'incident' AND l.fingerprint = i.fingerprint
                WHERE l.fingerprint IS NULL
                """
            ).fetchall()
            operational_rows = self.connection.execute(
                """
                SELECT o.fingerprint, o.service_name, o.dependency || ' dependency: ' || o.latest_line AS line
                FROM operational_incidents o
                LEFT JOIN incident_lifecycle l ON l.family_type = 'operational' AND l.fingerprint = o.fingerprint
                WHERE l.fingerprint IS NULL
                """
            ).fetchall()
            for family_type, rows in (("incident", incident_rows), ("operational", operational_rows)):
                for row in rows:
                    line = str(row["line"] or "")
                    self.connection.execute(
                        "INSERT INTO incident_lifecycle (family_type, fingerprint, service_name, state, title, state_changed_at)"
                        " VALUES (?, ?, ?, ?, ?, ?)",
                        (family_type, row["fingerprint"], row["service_name"], NEW, clean_title(line), format_dt(now)),
                    )
                    self._insert_transition(
                        family_type=family_type,
                        fingerprint=str(row["fingerprint"]),
                        service_name=str(row["service_name"]),
                        from_state=None,
                        to_state=NEW,
                        now=now,
                        actor="sre-agent",
                        decision=None,
                        reason="backfilled: recorded before the triage lifecycle existed",
                        inputs={"line": line},
                        actions=[],
                        links={},
                        outcome=None,
                        model=None,
                        prompt_version=None,
                    )
                    added += 1
            self.connection.commit()
        return added

    def update_links(self, family_type: str, fingerprint: str, links: dict[str, Any]) -> None:
        with self._lock:
            current = self.get(family_type, fingerprint)
            if current is None:
                return
            merged = {**current.links, **links}
            if merged == current.links:
                return
            self.connection.execute(
                "UPDATE incident_lifecycle SET links_json = ? WHERE family_type = ? AND fingerprint = ?",
                (json.dumps(merged, sort_keys=True), family_type, fingerprint),
            )
            self.connection.commit()

    def due_for_close(self, *, now: datetime, last_seen: dict[tuple[str, str], str]) -> list[Lifecycle]:
        """Verifying families whose quiet window has passed with no new sighting."""
        due = []
        for item in self.list(states=(VERIFYING,)):
            hours = item.quiet_hours or DEFAULT_QUIET_HOURS
            changed = parse_dt(item.state_changed_at)
            if changed is None or now - changed < timedelta(hours=hours):
                continue
            seen = parse_dt(last_seen.get((item.family_type, item.fingerprint)))
            if seen is not None and seen > changed:
                continue
            due.append(item)
        return due

    def _insert_transition(
        self,
        *,
        family_type: str,
        fingerprint: str,
        service_name: str,
        from_state: str | None,
        to_state: str,
        now: datetime,
        actor: str,
        decision: str | None,
        reason: str,
        inputs: dict[str, Any],
        actions: list[Any],
        links: dict[str, Any],
        outcome: str | None,
        model: str | None,
        prompt_version: str | None,
    ) -> None:
        self.connection.execute(
            """
            INSERT INTO transitions (
              family_type, fingerprint, service_name, from_state, to_state, at, actor, decision, reason,
              inputs_json, actions_json, links_json, outcome, model, prompt_version
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                family_type,
                fingerprint,
                service_name,
                from_state,
                to_state,
                format_dt(now),
                actor,
                decision,
                reason,
                json.dumps(inputs, sort_keys=True, default=str),
                json.dumps(actions, sort_keys=True, default=str),
                json.dumps(links, sort_keys=True, default=str),
                outcome,
                model,
                prompt_version,
            ),
        )


LIFECYCLE_SELECT = """
    SELECT l.*, i.issue_repo AS legacy_issue_repo, i.issue_number AS legacy_issue_number,
      i.issue_url AS legacy_issue_url
    FROM incident_lifecycle l
    LEFT JOIN incidents i ON l.family_type = 'incident' AND i.fingerprint = l.fingerprint
"""


def lifecycle_from_row(row: sqlite3.Row | None) -> Lifecycle | None:
    if row is None:
        return None
    return Lifecycle(
        family_type=str(row["family_type"]),
        fingerprint=str(row["fingerprint"]),
        service_name=str(row["service_name"]),
        state=str(row["state"]),
        title=str(row["title"] or ""),
        decision=row["decision"],
        reason=row["reason"],
        state_changed_at=str(row["state_changed_at"]),
        quiet_hours=int(row["quiet_hours"]) if row["quiet_hours"] is not None else None,
        links=links_with_legacy_issue(row),
    )


def links_with_legacy_issue(row: sqlite3.Row) -> dict[str, Any]:
    """Families recorded before the lifecycle keep their GitHub issue in the
    incidents table; read it from there instead of rewriting stored rows."""
    links = json.loads(row["links_json"] or "{}")
    keys = row.keys()
    if "issue_url" not in links and "legacy_issue_url" in keys and row["legacy_issue_url"]:
        links["issue_url"] = row["legacy_issue_url"]
        if row["legacy_issue_number"] is not None:
            links["issue_number"] = int(row["legacy_issue_number"])
        if row["legacy_issue_repo"]:
            links["issue_repo"] = row["legacy_issue_repo"]
    return links


def transition_from_row(row: sqlite3.Row) -> Transition:
    return Transition(
        id=int(row["id"]),
        family_type=str(row["family_type"]),
        fingerprint=str(row["fingerprint"]),
        service_name=str(row["service_name"]),
        from_state=row["from_state"],
        to_state=str(row["to_state"]),
        at=str(row["at"]),
        actor=str(row["actor"]),
        decision=row["decision"],
        reason=str(row["reason"]),
        inputs=json.loads(row["inputs_json"] or "{}"),
        actions=json.loads(row["actions_json"] or "[]"),
        links=json.loads(row["links_json"] or "{}"),
        outcome=row["outcome"],
        model=row["model"],
        prompt_version=row["prompt_version"],
    )


_TITLE_PREFIXES = (
    r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?(?:\s+UTC)?",
    r"\[\d+\]",
    r"\d{2}:\d{2}:\d{2}(?:[.,]\d+)?",
)


def clean_title(line: str, limit: int = 120) -> str:
    """A readable family title: the log line without leading timestamps, pids,
    or box-drawing characters from rich tracebacks."""
    text = line.strip()
    dependency = re.match(r"^([\w.-]+ dependency: )(.*)$", text, flags=re.S)
    if dependency:
        return dependency.group(1) + clean_title(dependency.group(2), limit=limit - len(dependency.group(1)))
    prefix = re.compile(r"^(?:" + "|".join(_TITLE_PREFIXES) + r")\s*")
    for _ in range(4):
        stripped = prefix.sub("", text)
        if stripped == text:
            break
        text = stripped
    text = re.sub(r"[│┃╭╮╰╯─━]+", " ", text)
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) > limit:
        text = text[: limit - 1].rstrip() + "…"
    return text or "(empty log line)"
