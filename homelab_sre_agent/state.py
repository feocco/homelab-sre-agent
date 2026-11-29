from __future__ import annotations

import itertools
import secrets
import sqlite3
import threading
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path


def utc_now() -> datetime:
    return datetime.now(UTC)


def format_dt(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="seconds")


def parse_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


@dataclass(frozen=True)
class IncidentRecord:
    fingerprint: str
    service_name: str
    issue_repo: str
    issue_number: int | None
    issue_url: str | None
    count: int
    issue_create_claimed_at: str | None
    issue_create_failed_at: str | None
    last_comment_at: str | None
    pending_comment_count: int
    pending_comment_first_seen_at: str | None
    pending_comment_last_seen_at: str | None
    pending_comment_line: str | None
    pending_comment_bundle_reference: str | None
    latest_diagnostic_reference: str | None
    latest_diagnostic_object_key: str | None
    latest_diagnostic_uploaded_at: str | None


@dataclass(frozen=True)
class IssueClaim:
    action: str
    record: IncidentRecord


@dataclass(frozen=True)
class CommentRollup:
    count: int
    first_seen_at: str
    last_seen_at: str
    line: str
    bundle_reference: str


@dataclass(frozen=True)
class RecurrenceSummary:
    total_count: int
    first_seen_at: str | None
    latest_seen_at: str | None
    last_24h_count: int
    last_7d_count: int
    last_14d_count: int
    average_gap_seconds: int | None
    likelihood: str


@dataclass(frozen=True)
class PhoneApprovalToken:
    token: str
    fingerprint: str
    service_name: str
    issue_repo: str
    issue_number: int
    issue_url: str
    created_at: str


@dataclass(frozen=True)
class OperationalIncidentRecord:
    fingerprint: str
    service_name: str
    issue_repo: str
    dependency: str
    reason: str
    first_seen_at: str
    latest_seen_at: str
    total_count: int
    latest_line: str
    latest_diagnostic_reference: str
    last_notification_at: str | None
    notification_count: int


@dataclass(frozen=True)
class DashboardFamilySummary:
    family_type: str
    fingerprint: str
    service_name: str
    issue_repo: str
    issue_number: int | None
    issue_url: str | None
    count: int
    first_seen_at: str
    last_seen_at: str
    last_24h_count: int | None
    last_7d_count: int | None
    last_14d_count: int | None
    source_fingerprint_count: int | None
    severity: str | None
    latest_line: str
    latest_diagnostic_reference: str | None
    dependency: str | None
    reason: str | None
    notification_count: int
    dispatch_count: int
    last_dispatch_at: str | None
    approval_token_count: int
    used_approval_token_count: int


@dataclass(frozen=True)
class DashboardObservation:
    observed_at: str
    severity: str
    source_fingerprint: str
    representative_line: str
    diagnostic_reference: str


@dataclass(frozen=True)
class DashboardDispatch:
    id: int
    source_repo: str
    service_name: str
    fingerprint: str
    created_at: str


@dataclass(frozen=True)
class DashboardApproval:
    service_name: str
    issue_repo: str
    issue_number: int
    issue_url: str
    created_at: str
    used_at: str | None


@dataclass(frozen=True)
class DashboardFamilyDetail:
    summary: DashboardFamilySummary
    observations: tuple[DashboardObservation, ...]
    dispatches: tuple[DashboardDispatch, ...]
    approvals: tuple[DashboardApproval, ...]


class StateStore:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.connection = sqlite3.connect(str(path), check_same_thread=False)
        self.connection.row_factory = sqlite3.Row
        self.migrate()

    def migrate(self) -> None:
        with self._lock:
            self.connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS incidents (
                  fingerprint TEXT PRIMARY KEY,
                  service_name TEXT NOT NULL,
                  issue_repo TEXT NOT NULL,
                  issue_number INTEGER,
                  issue_url TEXT,
                  first_seen_at TEXT NOT NULL,
                  last_seen_at TEXT NOT NULL,
                  count INTEGER NOT NULL,
                  issue_create_claimed_at TEXT,
                  issue_create_failed_at TEXT,
                  last_comment_at TEXT,
                  pending_comment_count INTEGER NOT NULL DEFAULT 0,
                  pending_comment_first_seen_at TEXT,
                  pending_comment_last_seen_at TEXT,
                  pending_comment_line TEXT,
                  pending_comment_bundle_reference TEXT
                );

                CREATE TABLE IF NOT EXISTS dispatches (
                  id INTEGER PRIMARY KEY AUTOINCREMENT,
                  source_repo TEXT NOT NULL,
                  service_name TEXT NOT NULL,
                  fingerprint TEXT NOT NULL,
                  created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS phone_approval_tokens (
                  token TEXT PRIMARY KEY,
                  fingerprint TEXT NOT NULL,
                  service_name TEXT NOT NULL,
                  issue_repo TEXT NOT NULL,
                  issue_number INTEGER NOT NULL,
                  issue_url TEXT NOT NULL,
                  created_at TEXT NOT NULL,
                  used_at TEXT
                );

                CREATE TABLE IF NOT EXISTS incident_observations (
                  id INTEGER PRIMARY KEY AUTOINCREMENT,
                  fingerprint TEXT NOT NULL,
                  service_name TEXT NOT NULL,
                  issue_repo TEXT NOT NULL,
                  source_fingerprint TEXT NOT NULL,
                  severity TEXT NOT NULL,
                  observed_at TEXT NOT NULL,
                  representative_line TEXT NOT NULL,
                  diagnostic_reference TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS operational_incidents (
                  fingerprint TEXT PRIMARY KEY,
                  service_name TEXT NOT NULL,
                  issue_repo TEXT NOT NULL,
                  dependency TEXT NOT NULL,
                  reason TEXT NOT NULL,
                  first_seen_at TEXT NOT NULL,
                  latest_seen_at TEXT NOT NULL,
                  total_count INTEGER NOT NULL,
                  latest_line TEXT NOT NULL,
                  latest_diagnostic_reference TEXT NOT NULL,
                  last_notification_at TEXT,
                  notification_count INTEGER NOT NULL DEFAULT 0
                );
                """
            )
            self._ensure_column("incidents", "issue_create_claimed_at", "TEXT")
            self._ensure_column("incidents", "issue_create_failed_at", "TEXT")
            self._ensure_column("incidents", "last_comment_at", "TEXT")
            self._ensure_column("incidents", "pending_comment_count", "INTEGER NOT NULL DEFAULT 0")
            self._ensure_column("incidents", "pending_comment_first_seen_at", "TEXT")
            self._ensure_column("incidents", "pending_comment_last_seen_at", "TEXT")
            self._ensure_column("incidents", "pending_comment_line", "TEXT")
            self._ensure_column("incidents", "pending_comment_bundle_reference", "TEXT")
            self._ensure_column("incidents", "latest_diagnostic_reference", "TEXT")
            self._ensure_column("incidents", "latest_diagnostic_object_key", "TEXT")
            self._ensure_column("incidents", "latest_diagnostic_uploaded_at", "TEXT")
            self.connection.commit()

    def record_operational_observation(
        self,
        *,
        fingerprint: str,
        service_name: str,
        issue_repo: str,
        dependency: str,
        reason: str,
        observed_at: datetime,
        line: str,
        diagnostic_reference: str,
    ) -> OperationalIncidentRecord:
        timestamp = format_dt(observed_at)
        with self._lock:
            existing = self.get_operational_incident(fingerprint)
            if existing is None:
                self.connection.execute(
                    """
                    INSERT INTO operational_incidents (
                      fingerprint,
                      service_name,
                      issue_repo,
                      dependency,
                      reason,
                      first_seen_at,
                      latest_seen_at,
                      total_count,
                      latest_line,
                      latest_diagnostic_reference
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                    """,
                    (
                        fingerprint,
                        service_name,
                        issue_repo,
                        dependency,
                        reason,
                        timestamp,
                        timestamp,
                        line,
                        diagnostic_reference,
                    ),
                )
            else:
                self.connection.execute(
                    """
                    UPDATE operational_incidents
                    SET latest_seen_at = ?,
                        total_count = total_count + 1,
                        latest_line = ?,
                        latest_diagnostic_reference = ?
                    WHERE fingerprint = ?
                    """,
                    (timestamp, line, diagnostic_reference, fingerprint),
                )
            self.connection.commit()
            record = self.get_operational_incident(fingerprint)
            assert record is not None
            return record

    def get_operational_incident(self, fingerprint: str) -> OperationalIncidentRecord | None:
        with self._lock:
            row = self.connection.execute(
                "SELECT * FROM operational_incidents WHERE fingerprint = ?",
                (fingerprint,),
            ).fetchone()
            return operational_incident_from_row(row)

    def mark_operational_notification_sent(self, *, fingerprint: str, now: datetime) -> OperationalIncidentRecord:
        with self._lock:
            self.connection.execute(
                """
                UPDATE operational_incidents
                SET last_notification_at = ?,
                    notification_count = notification_count + 1
                WHERE fingerprint = ?
                """,
                (format_dt(now), fingerprint),
            )
            self.connection.commit()
            record = self.get_operational_incident(fingerprint)
            assert record is not None
            return record

    def _ensure_column(self, table: str, column: str, definition: str) -> None:
        rows = self.connection.execute(f"PRAGMA table_info({table})").fetchall()
        if any(str(row["name"]) == column for row in rows):
            return
        self.connection.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")

    def record_seen(self, *, fingerprint: str, service_name: str, issue_repo: str, now: datetime) -> IncidentRecord:
        with self._lock:
            existing = self.get_incident(fingerprint)
            timestamp = format_dt(now)
            if existing is None:
                self.connection.execute(
                    """
                    INSERT INTO incidents (
                      fingerprint, service_name, issue_repo, first_seen_at, last_seen_at, count
                    ) VALUES (?, ?, ?, ?, ?, 1)
                    """,
                    (fingerprint, service_name, issue_repo, timestamp, timestamp),
                )
                self.connection.commit()
                created = self.get_incident(fingerprint)
                assert created is not None
                return created

            self.connection.execute(
                "UPDATE incidents SET last_seen_at = ?, count = count + 1 WHERE fingerprint = ?",
                (timestamp, fingerprint),
            )
            self.connection.commit()
            updated = self.get_incident(fingerprint)
            assert updated is not None
            return updated

    def claim_issue_for_incident(
        self,
        *,
        fingerprint: str,
        service_name: str,
        issue_repo: str,
        now: datetime,
        claim_ttl_seconds: int,
    ) -> IssueClaim:
        with self._lock:
            timestamp = format_dt(now)
            existing = self.get_incident(fingerprint)
            if existing is None:
                self.connection.execute(
                    """
                    INSERT INTO incidents (
                      fingerprint,
                      service_name,
                      issue_repo,
                      first_seen_at,
                      last_seen_at,
                      count,
                      issue_create_claimed_at
                    ) VALUES (?, ?, ?, ?, ?, 1, ?)
                    """,
                    (fingerprint, service_name, issue_repo, timestamp, timestamp, timestamp),
                )
                self.connection.commit()
                created = self.get_incident(fingerprint)
                assert created is not None
                return IssueClaim("create_issue", created)

            self.connection.execute(
                """
                UPDATE incidents
                SET last_seen_at = ?, count = count + 1
                WHERE fingerprint = ?
                """,
                (timestamp, fingerprint),
            )
            self.connection.commit()
            updated = self.get_incident(fingerprint)
            assert updated is not None

            if updated.issue_number is not None:
                return IssueClaim("reuse_issue", updated)

            claimed_at = parse_dt(updated.issue_create_claimed_at)
            claim_expired = claimed_at is None or now - claimed_at >= timedelta(seconds=claim_ttl_seconds)
            if claim_expired:
                self.connection.execute(
                    """
                    UPDATE incidents
                    SET issue_create_claimed_at = ?, issue_create_failed_at = NULL
                    WHERE fingerprint = ?
                    """,
                    (timestamp, fingerprint),
                )
                self.connection.commit()
                claimed = self.get_incident(fingerprint)
                assert claimed is not None
                return IssueClaim("create_issue", claimed)

            return IssueClaim("issue_creation_in_flight", updated)

    def get_incident(self, fingerprint: str) -> IncidentRecord | None:
        with self._lock:
            row = self.connection.execute(
                "SELECT * FROM incidents WHERE fingerprint = ?",
                (fingerprint,),
            ).fetchone()
            return incident_from_row(row)

    def get_incident_by_issue(self, *, issue_repo: str, issue_number: int) -> IncidentRecord | None:
        with self._lock:
            row = self.connection.execute(
                """
                SELECT * FROM incidents
                WHERE issue_repo = ? AND issue_number = ?
                ORDER BY last_seen_at DESC
                LIMIT 1
                """,
                (issue_repo, issue_number),
            ).fetchone()
            return incident_from_row(row)

    def recent_incident_for_service(
        self,
        *,
        service_name: str,
        issue_repo: str,
        since: datetime,
    ) -> IncidentRecord | None:
        with self._lock:
            row = self.connection.execute(
                """
                SELECT * FROM incidents
                WHERE service_name = ? AND issue_repo = ? AND last_seen_at >= ?
                ORDER BY last_seen_at DESC
                LIMIT 1
                """,
                (service_name, issue_repo, format_dt(since)),
            ).fetchone()
            return incident_from_row(row)

    def set_issue(self, *, fingerprint: str, issue_number: int, issue_url: str, now: datetime | None = None) -> None:
        timestamp = format_dt(now or utc_now())
        with self._lock:
            self.connection.execute(
                """
                UPDATE incidents
                SET issue_number = ?,
                    issue_url = ?,
                    issue_create_claimed_at = NULL,
                    issue_create_failed_at = NULL,
                    last_comment_at = COALESCE(last_comment_at, ?)
                WHERE fingerprint = ?
                """,
                (issue_number, issue_url, timestamp, fingerprint),
            )
            self.connection.commit()

    def fail_issue_claim(self, *, fingerprint: str, now: datetime) -> None:
        with self._lock:
            self.connection.execute(
                """
                UPDATE incidents
                SET issue_create_claimed_at = NULL, issue_create_failed_at = ?
                WHERE fingerprint = ?
                """,
                (format_dt(now), fingerprint),
            )
            self.connection.commit()

    def record_observation(
        self,
        *,
        fingerprint: str,
        service_name: str,
        issue_repo: str,
        source_fingerprint: str,
        severity: str,
        observed_at: datetime,
        representative_line: str,
        diagnostic_reference: str,
    ) -> RecurrenceSummary:
        timestamp = format_dt(observed_at)
        with self._lock:
            self.connection.execute(
                """
                INSERT INTO incident_observations (
                  fingerprint,
                  service_name,
                  issue_repo,
                  source_fingerprint,
                  severity,
                  observed_at,
                  representative_line,
                  diagnostic_reference
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    fingerprint,
                    service_name,
                    issue_repo,
                    source_fingerprint,
                    severity,
                    timestamp,
                    representative_line,
                    diagnostic_reference,
                ),
            )
            self.connection.execute(
                "UPDATE incidents SET latest_diagnostic_reference = ? WHERE fingerprint = ?",
                (diagnostic_reference, fingerprint),
            )
            self.connection.commit()
            return self.recurrence_summary(fingerprint=fingerprint, now=observed_at)

    def set_diagnostic_object_key(self, *, fingerprint: str, object_key: str, uploaded_at: datetime) -> None:
        with self._lock:
            self.connection.execute(
                """
                UPDATE incidents
                SET latest_diagnostic_object_key = ?,
                    latest_diagnostic_uploaded_at = ?
                WHERE fingerprint = ?
                """,
                (object_key, format_dt(uploaded_at), fingerprint),
            )
            self.connection.commit()

    def recurrence_summary(self, *, fingerprint: str, now: datetime) -> RecurrenceSummary:
        with self._lock:
            rows = self.connection.execute(
                """
                SELECT observed_at FROM incident_observations
                WHERE fingerprint = ?
                ORDER BY observed_at ASC
                """,
                (fingerprint,),
            ).fetchall()
        observed = [value for value in (parse_dt(str(row["observed_at"])) for row in rows) if value is not None]
        if not observed:
            return RecurrenceSummary(
                total_count=0,
                first_seen_at=None,
                latest_seen_at=None,
                last_24h_count=0,
                last_7d_count=0,
                last_14d_count=0,
                average_gap_seconds=None,
                likelihood="unknown",
            )
        gaps = [int((right - left).total_seconds()) for left, right in itertools.pairwise(observed) if right >= left]
        last_24h = now - timedelta(hours=24)
        last_7d = now - timedelta(days=7)
        last_14d = now - timedelta(days=14)
        last_14d_count = sum(1 for item in observed if item >= last_14d)
        if last_14d_count >= 3:
            likelihood = "likely"
        elif last_14d_count == 2:
            likelihood = "possible"
        else:
            likelihood = "unlikely"
        return RecurrenceSummary(
            total_count=len(observed),
            first_seen_at=format_dt(observed[0]),
            latest_seen_at=format_dt(observed[-1]),
            last_24h_count=sum(1 for item in observed if item >= last_24h),
            last_7d_count=sum(1 for item in observed if item >= last_7d),
            last_14d_count=last_14d_count,
            average_gap_seconds=int(sum(gaps) / len(gaps)) if gaps else None,
            likelihood=likelihood,
        )

    def record_pending_comment(
        self,
        *,
        fingerprint: str,
        now: datetime,
        line: str,
        bundle_reference: str,
        cooldown_seconds: int,
    ) -> CommentRollup | None:
        timestamp = format_dt(now)
        with self._lock:
            self.connection.execute(
                """
                UPDATE incidents
                SET pending_comment_count = pending_comment_count + 1,
                    pending_comment_first_seen_at = COALESCE(pending_comment_first_seen_at, ?),
                    pending_comment_last_seen_at = ?,
                    pending_comment_line = ?,
                    pending_comment_bundle_reference = ?
                WHERE fingerprint = ?
                """,
                (timestamp, timestamp, line, bundle_reference, fingerprint),
            )
            self.connection.commit()
            record = self.get_incident(fingerprint)
            if record is None or record.issue_number is None:
                return None
            last_comment_at = parse_dt(record.last_comment_at)
            if last_comment_at is not None and now - last_comment_at < timedelta(seconds=cooldown_seconds):
                return None
            if record.pending_comment_count <= 0:
                return None
            return CommentRollup(
                count=record.pending_comment_count,
                first_seen_at=record.pending_comment_first_seen_at or timestamp,
                last_seen_at=record.pending_comment_last_seen_at or timestamp,
                line=record.pending_comment_line or line,
                bundle_reference=record.pending_comment_bundle_reference or bundle_reference,
            )

    def mark_comment_sent(self, *, fingerprint: str, now: datetime) -> None:
        with self._lock:
            self.connection.execute(
                """
                UPDATE incidents
                SET last_comment_at = ?,
                    pending_comment_count = 0,
                    pending_comment_first_seen_at = NULL,
                    pending_comment_last_seen_at = NULL,
                    pending_comment_line = NULL,
                    pending_comment_bundle_reference = NULL
                WHERE fingerprint = ?
                """,
                (format_dt(now), fingerprint),
            )
            self.connection.commit()

    def dispatch_count(self, *, source_repo: str | None = None, since: datetime) -> int:
        with self._lock:
            if source_repo is None:
                row = self.connection.execute(
                    "SELECT COUNT(*) AS count FROM dispatches WHERE created_at >= ?",
                    (format_dt(since),),
                ).fetchone()
            else:
                row = self.connection.execute(
                    "SELECT COUNT(*) AS count FROM dispatches WHERE source_repo = ? AND created_at >= ?",
                    (source_repo, format_dt(since)),
                ).fetchone()
            return int(row["count"])

    def recent_dispatch_exists(self, *, fingerprint: str, since: datetime) -> bool:
        with self._lock:
            row = self.connection.execute(
                "SELECT 1 FROM dispatches WHERE fingerprint = ? AND created_at >= ? LIMIT 1",
                (fingerprint, format_dt(since)),
            ).fetchone()
            return row is not None

    def record_dispatch(self, *, source_repo: str, service_name: str, fingerprint: str, now: datetime) -> None:
        with self._lock:
            self.connection.execute(
                "INSERT INTO dispatches (source_repo, service_name, fingerprint, created_at) VALUES (?, ?, ?, ?)",
                (source_repo, service_name, fingerprint, format_dt(now)),
            )
            self.connection.commit()

    def create_phone_approval_token(
        self,
        *,
        fingerprint: str,
        service_name: str,
        issue_repo: str,
        issue_number: int,
        issue_url: str,
        now: datetime,
    ) -> str:
        token = secrets.token_urlsafe(24)
        with self._lock:
            self.connection.execute(
                """
                INSERT INTO phone_approval_tokens (
                  token, fingerprint, service_name, issue_repo, issue_number, issue_url, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (token, fingerprint, service_name, issue_repo, issue_number, issue_url, format_dt(now)),
            )
            self.connection.commit()
        return token

    def consume_phone_approval_token(
        self,
        token: str,
        *,
        now: datetime,
        max_age_seconds: int,
    ) -> PhoneApprovalToken | None:
        cutoff = format_dt(now - timedelta(seconds=max_age_seconds))
        timestamp = format_dt(now)
        with self._lock:
            row = self.connection.execute(
                """
                SELECT * FROM phone_approval_tokens
                WHERE token = ? AND used_at IS NULL AND created_at >= ?
                LIMIT 1
                """,
                (token, cutoff),
            ).fetchone()
            if row is None:
                return None
            self.connection.execute(
                "UPDATE phone_approval_tokens SET used_at = ? WHERE token = ?",
                (timestamp, token),
            )
            self.connection.commit()
            return phone_approval_token_from_row(row)

    def list_dashboard_families(
        self,
        *,
        family_type: str = "all",
        service_name: str | None = None,
        since: datetime | None = None,
        limit: int = 100,
        now: datetime | None = None,
    ) -> list[DashboardFamilySummary]:
        now = now or utc_now()
        family_type = normalized_family_type(family_type)
        limit = max(1, min(limit, 500))
        summaries: list[DashboardFamilySummary] = []
        with self._lock:
            if family_type in {"all", "incident"}:
                summaries.extend(
                    incident_summary_from_row(row)
                    for row in self.connection.execute(
                        INCIDENT_DASHBOARD_QUERY,
                        dashboard_window_params(now),
                    ).fetchall()
                )
            if family_type in {"all", "operational"}:
                summaries.extend(
                    operational_summary_from_row(row)
                    for row in self.connection.execute(OPERATIONAL_DASHBOARD_QUERY).fetchall()
                )

        filtered = []
        for item in summaries:
            seen_at = dashboard_seen_at(item)
            if (service_name is None or item.service_name == service_name) and (
                since is None or seen_at is None or seen_at >= since
            ):
                filtered.append(item)
        filtered.sort(key=lambda item: item.last_seen_at, reverse=True)
        return filtered[:limit]

    def get_dashboard_family(
        self,
        *,
        family_type: str,
        fingerprint: str,
        now: datetime | None = None,
        observation_limit: int = 25,
    ) -> DashboardFamilyDetail | None:
        now = now or utc_now()
        family_type = normalized_family_type(family_type)
        observation_limit = max(1, min(observation_limit, 100))
        if family_type == "all":
            return None

        with self._lock:
            if family_type == "incident":
                row = self.connection.execute(
                    f"{INCIDENT_DASHBOARD_QUERY} HAVING i.fingerprint = ?",
                    (*dashboard_window_params(now), fingerprint),
                ).fetchone()
                if row is None:
                    return None
                summary = incident_summary_from_row(row)
                observation_rows = self.connection.execute(
                    """
                    SELECT observed_at, severity, source_fingerprint, representative_line, diagnostic_reference
                    FROM incident_observations
                    WHERE fingerprint = ?
                    ORDER BY observed_at DESC, id DESC
                    LIMIT ?
                    """,
                    (fingerprint, observation_limit),
                ).fetchall()
                observations = tuple(dashboard_observation_from_row(item) for item in observation_rows)
            else:
                row = self.connection.execute(
                    f"{OPERATIONAL_DASHBOARD_QUERY} WHERE fingerprint = ?",
                    (fingerprint,),
                ).fetchone()
                if row is None:
                    return None
                summary = operational_summary_from_row(row)
                observations = (
                    DashboardObservation(
                        observed_at=summary.last_seen_at,
                        severity="operational",
                        source_fingerprint=summary.fingerprint,
                        representative_line=summary.latest_line,
                        diagnostic_reference=summary.latest_diagnostic_reference or "",
                    ),
                )

            dispatch_rows = self.connection.execute(
                """
                SELECT id, source_repo, service_name, fingerprint, created_at
                FROM dispatches
                WHERE fingerprint = ?
                ORDER BY created_at DESC, id DESC
                """,
                (fingerprint,),
            ).fetchall()
            approval_rows = self.connection.execute(
                """
                SELECT service_name, issue_repo, issue_number, issue_url, created_at, used_at
                FROM phone_approval_tokens
                WHERE fingerprint = ?
                ORDER BY created_at DESC
                """,
                (fingerprint,),
            ).fetchall()

        return DashboardFamilyDetail(
            summary=summary,
            observations=observations,
            dispatches=tuple(dashboard_dispatch_from_row(item) for item in dispatch_rows),
            approvals=tuple(dashboard_approval_from_row(item) for item in approval_rows),
        )


def incident_from_row(row: sqlite3.Row | None) -> IncidentRecord | None:
    if row is None:
        return None
    return IncidentRecord(
        fingerprint=str(row["fingerprint"]),
        service_name=str(row["service_name"]),
        issue_repo=str(row["issue_repo"]),
        issue_number=int(row["issue_number"]) if row["issue_number"] is not None else None,
        issue_url=str(row["issue_url"]) if row["issue_url"] else None,
        count=int(row["count"]),
        issue_create_claimed_at=str(row["issue_create_claimed_at"]) if row["issue_create_claimed_at"] else None,
        issue_create_failed_at=str(row["issue_create_failed_at"]) if row["issue_create_failed_at"] else None,
        last_comment_at=str(row["last_comment_at"]) if row["last_comment_at"] else None,
        pending_comment_count=int(row["pending_comment_count"] or 0),
        pending_comment_first_seen_at=str(row["pending_comment_first_seen_at"])
        if row["pending_comment_first_seen_at"]
        else None,
        pending_comment_last_seen_at=str(row["pending_comment_last_seen_at"])
        if row["pending_comment_last_seen_at"]
        else None,
        pending_comment_line=str(row["pending_comment_line"]) if row["pending_comment_line"] else None,
        pending_comment_bundle_reference=str(row["pending_comment_bundle_reference"])
        if row["pending_comment_bundle_reference"]
        else None,
        latest_diagnostic_reference=str(row["latest_diagnostic_reference"])
        if row["latest_diagnostic_reference"]
        else None,
        latest_diagnostic_object_key=str(row["latest_diagnostic_object_key"])
        if row["latest_diagnostic_object_key"]
        else None,
        latest_diagnostic_uploaded_at=str(row["latest_diagnostic_uploaded_at"])
        if row["latest_diagnostic_uploaded_at"]
        else None,
    )


def operational_incident_from_row(row: sqlite3.Row | None) -> OperationalIncidentRecord | None:
    if row is None:
        return None
    return OperationalIncidentRecord(
        fingerprint=str(row["fingerprint"]),
        service_name=str(row["service_name"]),
        issue_repo=str(row["issue_repo"]),
        dependency=str(row["dependency"]),
        reason=str(row["reason"]),
        first_seen_at=str(row["first_seen_at"]),
        latest_seen_at=str(row["latest_seen_at"]),
        total_count=int(row["total_count"]),
        latest_line=str(row["latest_line"]),
        latest_diagnostic_reference=str(row["latest_diagnostic_reference"]),
        last_notification_at=str(row["last_notification_at"]) if row["last_notification_at"] else None,
        notification_count=int(row["notification_count"] or 0),
    )


def phone_approval_token_from_row(row: sqlite3.Row) -> PhoneApprovalToken:
    return PhoneApprovalToken(
        token=str(row["token"]),
        fingerprint=str(row["fingerprint"]),
        service_name=str(row["service_name"]),
        issue_repo=str(row["issue_repo"]),
        issue_number=int(row["issue_number"]),
        issue_url=str(row["issue_url"]),
        created_at=str(row["created_at"]),
    )


INCIDENT_DASHBOARD_QUERY = """
SELECT
  i.*,
  COUNT(o.id) AS observation_count,
  COUNT(DISTINCT o.source_fingerprint) AS source_fingerprint_count,
  SUM(CASE WHEN o.observed_at >= ? THEN 1 ELSE 0 END) AS last_24h_count,
  SUM(CASE WHEN o.observed_at >= ? THEN 1 ELSE 0 END) AS last_7d_count,
  SUM(CASE WHEN o.observed_at >= ? THEN 1 ELSE 0 END) AS last_14d_count,
  COALESCE(MIN(o.observed_at), i.first_seen_at) AS dashboard_first_seen_at,
  COALESCE(MAX(o.observed_at), i.last_seen_at) AS dashboard_last_seen_at,
  (
    SELECT severity
    FROM incident_observations latest
    WHERE latest.fingerprint = i.fingerprint
    ORDER BY latest.observed_at DESC, latest.id DESC
    LIMIT 1
  ) AS latest_severity,
  (
    SELECT representative_line
    FROM incident_observations latest
    WHERE latest.fingerprint = i.fingerprint
    ORDER BY latest.observed_at DESC, latest.id DESC
    LIMIT 1
  ) AS latest_line,
  (
    SELECT diagnostic_reference
    FROM incident_observations latest
    WHERE latest.fingerprint = i.fingerprint
    ORDER BY latest.observed_at DESC, latest.id DESC
    LIMIT 1
  ) AS latest_observation_diagnostic_reference,
  (
    SELECT COUNT(*)
    FROM dispatches d
    WHERE d.fingerprint = i.fingerprint
  ) AS dispatch_count,
  (
    SELECT MAX(created_at)
    FROM dispatches d
    WHERE d.fingerprint = i.fingerprint
  ) AS last_dispatch_at,
  (
    SELECT COUNT(*)
    FROM phone_approval_tokens token
    WHERE token.fingerprint = i.fingerprint
  ) AS approval_token_count,
  (
    SELECT COUNT(*)
    FROM phone_approval_tokens token
    WHERE token.fingerprint = i.fingerprint AND token.used_at IS NOT NULL
  ) AS used_approval_token_count
FROM incidents i
LEFT JOIN incident_observations o ON o.fingerprint = i.fingerprint
GROUP BY i.fingerprint
"""

OPERATIONAL_DASHBOARD_QUERY = """
SELECT
  *,
  0 AS dispatch_count,
  NULL AS last_dispatch_at,
  0 AS approval_token_count,
  0 AS used_approval_token_count
FROM operational_incidents
"""


def dashboard_window_params(now: datetime) -> tuple[str, str, str]:
    return (
        format_dt(now - timedelta(hours=24)),
        format_dt(now - timedelta(days=7)),
        format_dt(now - timedelta(days=14)),
    )


def normalized_family_type(value: str) -> str:
    normalized = value.strip().lower()
    if normalized in {"incident", "operational"}:
        return normalized
    return "all"


def dashboard_seen_at(summary: DashboardFamilySummary) -> datetime | None:
    return parse_dt(summary.last_seen_at)


def incident_summary_from_row(row: sqlite3.Row) -> DashboardFamilySummary:
    observation_count = int(row["observation_count"] or 0)
    return DashboardFamilySummary(
        family_type="incident",
        fingerprint=str(row["fingerprint"]),
        service_name=str(row["service_name"]),
        issue_repo=str(row["issue_repo"]),
        issue_number=int(row["issue_number"]) if row["issue_number"] is not None else None,
        issue_url=str(row["issue_url"]) if row["issue_url"] else None,
        count=observation_count if observation_count > 0 else int(row["count"] or 0),
        first_seen_at=str(row["dashboard_first_seen_at"]),
        last_seen_at=str(row["dashboard_last_seen_at"]),
        last_24h_count=int(row["last_24h_count"] or 0),
        last_7d_count=int(row["last_7d_count"] or 0),
        last_14d_count=int(row["last_14d_count"] or 0),
        source_fingerprint_count=int(row["source_fingerprint_count"] or 0),
        severity=str(row["latest_severity"]) if row["latest_severity"] else None,
        latest_line=str(row["latest_line"] or ""),
        latest_diagnostic_reference=str(
            row["latest_observation_diagnostic_reference"] or row["latest_diagnostic_reference"] or ""
        )
        or None,
        dependency=None,
        reason=None,
        notification_count=0,
        dispatch_count=int(row["dispatch_count"] or 0),
        last_dispatch_at=str(row["last_dispatch_at"]) if row["last_dispatch_at"] else None,
        approval_token_count=int(row["approval_token_count"] or 0),
        used_approval_token_count=int(row["used_approval_token_count"] or 0),
    )


def operational_summary_from_row(row: sqlite3.Row) -> DashboardFamilySummary:
    return DashboardFamilySummary(
        family_type="operational",
        fingerprint=str(row["fingerprint"]),
        service_name=str(row["service_name"]),
        issue_repo=str(row["issue_repo"]),
        issue_number=None,
        issue_url=None,
        count=int(row["total_count"]),
        first_seen_at=str(row["first_seen_at"]),
        last_seen_at=str(row["latest_seen_at"]),
        last_24h_count=None,
        last_7d_count=None,
        last_14d_count=None,
        source_fingerprint_count=None,
        severity="operational",
        latest_line=str(row["latest_line"]),
        latest_diagnostic_reference=str(row["latest_diagnostic_reference"]),
        dependency=str(row["dependency"]),
        reason=str(row["reason"]),
        notification_count=int(row["notification_count"] or 0),
        dispatch_count=int(row["dispatch_count"] or 0),
        last_dispatch_at=str(row["last_dispatch_at"]) if row["last_dispatch_at"] else None,
        approval_token_count=int(row["approval_token_count"] or 0),
        used_approval_token_count=int(row["used_approval_token_count"] or 0),
    )


def dashboard_observation_from_row(row: sqlite3.Row) -> DashboardObservation:
    return DashboardObservation(
        observed_at=str(row["observed_at"]),
        severity=str(row["severity"]),
        source_fingerprint=str(row["source_fingerprint"]),
        representative_line=str(row["representative_line"]),
        diagnostic_reference=str(row["diagnostic_reference"]),
    )


def dashboard_dispatch_from_row(row: sqlite3.Row) -> DashboardDispatch:
    return DashboardDispatch(
        id=int(row["id"]),
        source_repo=str(row["source_repo"]),
        service_name=str(row["service_name"]),
        fingerprint=str(row["fingerprint"]),
        created_at=str(row["created_at"]),
    )


def dashboard_approval_from_row(row: sqlite3.Row) -> DashboardApproval:
    return DashboardApproval(
        service_name=str(row["service_name"]),
        issue_repo=str(row["issue_repo"]),
        issue_number=int(row["issue_number"]),
        issue_url=str(row["issue_url"]),
        created_at=str(row["created_at"]),
        used_at=str(row["used_at"]) if row["used_at"] else None,
    )
