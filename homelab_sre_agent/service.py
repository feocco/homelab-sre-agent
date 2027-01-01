from __future__ import annotations

import hashlib
import logging
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from fnmatch import fnmatch
from pathlib import Path
from typing import Any

from .config import Config
from .docker_logs import DockerLogCollector
from .github import GitHubAPIError, GitHubClient, IssueResult, public_github_message
from .lifecycle import CLOSED, DEFAULT_QUIET_HOURS, FIXING, VERIFYING, Lifecycle, LifecycleStore, clean_title
from .metadata import CatalogUnavailableError, ServiceCatalog, ServiceMetadata
from .notifications import IssueNotifier
from .redact import redact_text
from .state import CommentRollup, RecurrenceSummary, StateStore, parse_dt, utc_now
from .suppressions import load_suppressions

LOGGER = logging.getLogger("homelab-sre-agent")
MAX_PUBLIC_LINE_CHARS = 1000
ISSUE_CREATE_CLAIM_TTL_SECONDS = 300
EXCEPTION_RE = re.compile(r"\b([A-Za-z_][\w.]*Error|Exception):\s+(.+)")
SRE_LABEL = "homelab-sre"
AGENT_COMMENT_HEADER = "**homelab-sre-agent**"


class IncidentPayloadError(ValueError):
    pass


@dataclass(frozen=True)
class Incident:
    container_id: str | None
    container_name: str
    image: str
    severity: str
    matched_pattern: str
    line: str
    normalized_line: str
    fingerprint: str
    occurred_at: str
    detected_at: str

    @classmethod
    def from_payload(cls, payload: dict[str, Any]) -> Incident:
        incident = payload.get("incident")
        if not isinstance(incident, dict):
            raise IncidentPayloadError("payload.incident must be an object")
        container_name = str(incident.get("container_name") or "").strip()
        fingerprint = str(incident.get("fingerprint") or "").strip()
        if not container_name:
            raise IncidentPayloadError("incident.container_name is required")
        if not fingerprint:
            raise IncidentPayloadError("incident.fingerprint is required")
        return cls(
            container_id=optional_str(incident.get("container_id")),
            container_name=container_name,
            image=str(incident.get("image") or "unknown"),
            severity=str(incident.get("severity") or "ERROR"),
            matched_pattern=str(incident.get("matched_pattern") or ""),
            line=str(incident.get("line") or ""),
            normalized_line=str(incident.get("normalized_line") or ""),
            fingerprint=fingerprint,
            occurred_at=str(incident.get("occurred_at") or ""),
            detected_at=str(payload.get("detected_at") or ""),
        )


@dataclass(frozen=True)
class DiagnosticBundle:
    path: str
    reference: str


@dataclass(frozen=True)
class IssueAnalysis:
    summary: str
    observed: str
    expected: str
    representative_line: str


@dataclass(frozen=True)
class OperationalRoute:
    fingerprint: str
    dependency: str
    reason: str


class SREService:
    def __init__(
        self,
        *,
        config: Config,
        catalog: ServiceCatalog | None = None,
        catalog_loader: Callable[[], ServiceCatalog] | None = None,
        state: StateStore,
        github: GitHubClient,
        logs: DockerLogCollector,
        issue_notifier: IssueNotifier | None = None,
        now_func: Callable[[], datetime] | None = None,
        triage_notifier: Callable[[Lifecycle], None] | None = None,
    ) -> None:
        self.config = config
        if catalog is None and catalog_loader is None:
            raise ValueError("catalog or catalog_loader is required")
        self.catalog = catalog
        self.catalog_loader = catalog_loader
        self.state = state
        self.github = github
        self.logs = logs
        self.issue_notifier = issue_notifier
        self.now_func = now_func or utc_now
        self.triage_notifier = triage_notifier
        self.lifecycle = LifecycleStore(state)
        backfilled = self.lifecycle.backfill(self.now_func())
        if backfilled:
            LOGGER.info("Backfilled %d incident families into the triage lifecycle", backfilled)

    def handle_incident(self, payload: dict[str, Any]) -> dict[str, Any]:
        now = self.now_func()
        incident = Incident.from_payload(payload)
        service = self._catalog().match(container_name=incident.container_name, image=incident.image)

        if not service.sre_enabled:
            LOGGER.info("Ignored incident for %s container=%s: sre disabled", service.name, incident.container_name)
            return {"ok": True, "status": "ignored", "reason": "sre disabled", "service": service.name}

        suppression = next(
            (
                item
                for item in load_suppressions(self.config.suppressions_path, now.date())
                if item.matches(service.name, incident.line)
            ),
            None,
        )
        if suppression is not None:
            LOGGER.info(
                "Suppressed incident for %s by %s (expires %s)",
                service.name,
                suppression.id,
                suppression.expires.isoformat(),
            )
            return {
                "ok": True,
                "status": "suppressed",
                "service": service.name,
                "suppression": {"id": suppression.id, "expires": suppression.expires.isoformat()},
            }

        raw_logs = self._collect_logs(service, incident, now)
        bundle = self._write_diagnostic_bundle(service, incident, raw_logs, now)
        analysis = analyze_incident(incident, raw_logs)
        sanitized_line = redact_text(analysis.representative_line, limit=MAX_PUBLIC_LINE_CHARS)
        operational_route = classify_operational_route(service, analysis)
        if operational_route is not None:
            return self._handle_operational_incident(
                service=service,
                route=operational_route,
                line=sanitized_line,
                bundle=bundle,
                now=now,
            )
        state_key = self._state_key(service, incident, raw_logs, now)
        claim = self.state.claim_issue_for_incident(
            fingerprint=state_key,
            service_name=service.name,
            issue_repo=service.issue_repo,
            now=now,
            claim_ttl_seconds=ISSUE_CREATE_CLAIM_TTL_SECONDS,
        )
        recurrence = self.state.record_observation(
            fingerprint=state_key,
            service_name=service.name,
            issue_repo=service.issue_repo,
            source_fingerprint=incident.fingerprint,
            severity=incident.severity,
            observed_at=now,
            representative_line=sanitized_line,
            diagnostic_reference=bundle.reference,
        )
        lifecycle = self._observe_lifecycle(
            family_type="incident", fingerprint=state_key, service=service, line=sanitized_line, now=now
        )

        try:
            title = issue_title(service, incident, state_key)
            labels = sorted({*service.labels, SRE_LABEL, incident.severity.lower()})
            if claim.action == "create_issue":
                labels = self._ensure_service_labels(service, labels)
                issue = self.github.find_open_issue_by_title(
                    repo=service.issue_repo,
                    title=title,
                    label=SRE_LABEL if SRE_LABEL in labels else None,
                )
                issue_action = "reused"
                if issue is None:
                    try:
                        issue = self.github.create_issue(
                            repo=service.issue_repo,
                            title=title,
                            body=issue_body(
                                service,
                                incident,
                                analysis,
                                sanitized_line,
                                bundle,
                                self.config.dry_run,
                                state_key,
                                recurrence,
                            ),
                            labels=labels,
                        )
                    except Exception:
                        self.state.fail_issue_claim(fingerprint=state_key, now=now)
                        raise
                    issue_action = "created"
                issue_result = issue
                self.state.set_issue(fingerprint=state_key, issue_number=issue.number, issue_url=issue.url, now=now)
                self.lifecycle.update_links(
                    "incident",
                    state_key,
                    {"issue_repo": issue.repo, "issue_number": issue.number, "issue_url": issue.url},
                )
                if issue_action == "created":
                    self._notify_issue_created(service, incident, analysis, sanitized_line, state_key, issue, now)
            elif claim.action == "issue_creation_in_flight":
                LOGGER.info("Deferred issue update for %s fingerprint=%s", service.name, incident.fingerprint[:12])
                return {
                    "ok": True,
                    "status": "issue_creation_in_flight",
                    "service": service.name,
                    "lifecycle": lifecycle.state,
                    "issue": None,
                    "diagnostic": {"path": bundle.path, "reference": bundle.reference},
                    "dry_run": self.config.dry_run,
                }
            else:
                issue_result = IssueResult(
                    repo=service.issue_repo,
                    number=claim.record.issue_number or 0,
                    url=claim.record.issue_url
                    or f"https://github.com/{service.issue_repo}/issues/{claim.record.issue_number}",
                )
                rollup = self.state.record_pending_comment(
                    fingerprint=state_key,
                    now=now,
                    line=sanitized_line,
                    bundle_reference=bundle.reference,
                    cooldown_seconds=self.config.issue_comment_cooldown_seconds,
                )
                if rollup is not None and claim.record.issue_number is not None:
                    self.github.comment_issue(
                        repo=service.issue_repo,
                        issue_number=claim.record.issue_number,
                        body=agent_comment(issue_comment(rollup, recurrence)),
                    )
                    self.state.mark_comment_sent(fingerprint=state_key, now=now)
                issue_action = "updated"

        except (GitHubAPIError, OSError) as exc:
            # The observation and diagnostics are already stored. A GitHub failure
            # (403 permissions, 422 validation, network) must not turn into a 500,
            # which made the watcher drop the incident.
            if claim.action == "create_issue":
                self.state.fail_issue_claim(fingerprint=state_key, now=now)
            status = getattr(exc, "status", None)
            detail = github_failure_text(exc)
            cause = github_failure_cause(exc)
            LOGGER.warning(
                "Recorded incident for %s fingerprint=%s; GitHub sync failed for %s: %s%s",
                service.name,
                incident.fingerprint[:12],
                service.issue_repo,
                detail,
                f"; likely cause: {cause}" if cause else "",
            )
            return {
                "ok": True,
                "status": "recorded",
                "service": service.name,
                "lifecycle": lifecycle.state,
                "issue": None,
                "github_error": status or type(exc).__name__,
                "github_error_detail": f"{service.issue_repo}: {detail}"
                + (f"; likely cause: {cause}" if cause else ""),
                "diagnostic": {"path": bundle.path, "reference": bundle.reference},
                "dry_run": self.config.dry_run,
            }

        LOGGER.info("%s issue for %s fingerprint=%s", issue_action, service.name, incident.fingerprint[:12])
        return {
            "ok": True,
            "status": issue_action,
            "service": service.name,
            "lifecycle": lifecycle.state,
            "issue": {"repo": issue_result.repo, "number": issue_result.number, "url": issue_result.url},
            "diagnostic": {"path": bundle.path, "reference": bundle.reference},
            "dry_run": self.config.dry_run,
        }

    def _handle_operational_incident(
        self,
        *,
        service: ServiceMetadata,
        route: OperationalRoute,
        line: str,
        bundle: DiagnosticBundle,
        now: datetime,
    ) -> dict[str, Any]:
        record = self.state.record_operational_observation(
            fingerprint=route.fingerprint,
            service_name=service.name,
            issue_repo=service.issue_repo,
            dependency=route.dependency,
            reason=route.reason,
            observed_at=now,
            line=line,
            diagnostic_reference=bundle.reference,
        )
        lifecycle = self._observe_lifecycle(
            family_type="operational",
            fingerprint=route.fingerprint,
            service=service,
            line=f"{route.dependency} dependency: {line}",
            now=now,
        )
        notification_sent = False
        notification_reason = "disabled"
        if self.config.issue_notifications_enabled and self.issue_notifier is not None:
            last_notification_at = parse_dt(record.last_notification_at)
            if last_notification_at is None or now - last_notification_at >= timedelta(
                seconds=self.config.operational_notification_cooldown_seconds
            ):
                try:
                    self.issue_notifier.send_operational_incident(
                        service=service,
                        dependency=record.dependency,
                        reason=record.reason,
                        line=record.latest_line,
                        total_count=record.total_count,
                        latest_seen_at=record.latest_seen_at,
                    )
                except Exception:
                    LOGGER.exception("Failed to send SRE operational notification")
                    notification_reason = "send_failed"
                else:
                    record = self.state.mark_operational_notification_sent(fingerprint=route.fingerprint, now=now)
                    notification_sent = True
                    notification_reason = "sent"
            else:
                notification_reason = "cooldown"

        LOGGER.info(
            "Routed operational incident for %s dependency=%s fingerprint=%s",
            service.name,
            route.dependency,
            route.fingerprint[:12],
        )
        return {
            "ok": True,
            "status": "operational_dependency",
            "service": service.name,
            "lifecycle": lifecycle.state,
            "issue": None,
            "route": {
                "classification": "operational_dependency",
                "fingerprint": route.fingerprint,
                "dependency": route.dependency,
                "reason": route.reason,
            },
            "notification": {"sent": notification_sent, "reason": notification_reason},
            "diagnostic": {"path": bundle.path, "reference": bundle.reference},
            "dry_run": self.config.dry_run,
        }

    def _collect_logs(self, service: ServiceMetadata, incident: Incident, now: datetime) -> str:
        try:
            return self.logs.collect_many(
                container_names=service.containers,
                incident_container_id=incident.container_id,
                incident_container_name=incident.container_name,
                tail=self.config.docker_log_tail,
                since=now - timedelta(seconds=self.config.docker_log_lookback_seconds),
            )
        except Exception as exc:
            LOGGER.warning("Could not collect Docker logs for %s: %s", incident.container_name, exc)
            return f"Could not collect Docker logs: {exc}"

    def _write_diagnostic_bundle(
        self,
        service: ServiceMetadata,
        incident: Incident,
        raw_logs: str,
        now: datetime,
    ) -> DiagnosticBundle:
        stamp = now.strftime("%Y%m%dT%H%M%SZ")
        target_dir = self.config.diagnostic_dir / safe_segment(service.name)
        target_dir.mkdir(parents=True, exist_ok=True)
        path = target_dir / f"{stamp}-{incident.fingerprint[:12]}.log"
        text = "\n".join(
            [
                f"service={service.name}",
                f"container={incident.container_name}",
                f"image={incident.image}",
                f"severity={incident.severity}",
                f"fingerprint={incident.fingerprint}",
                f"occurred_at={incident.occurred_at}",
                f"detected_at={incident.detected_at}",
                f"log_lookback_seconds={self.config.docker_log_lookback_seconds}",
                "",
                raw_logs,
            ]
        )
        path.write_text(limit_bytes(text, self.config.diagnostic_max_bytes), encoding="utf-8")
        return DiagnosticBundle(path=str(path), reference=self._diagnostic_reference(path))

    def _diagnostic_reference(self, path: Path) -> str:
        try:
            relative = path.relative_to(self.config.diagnostic_dir)
        except ValueError:
            return str(path)
        return f"{self.config.diagnostic_reference_root.rstrip('/')}/{relative}"

    def _state_key(self, service: ServiceMetadata, incident: Incident, raw_logs: str, now: datetime) -> str:
        if self.config.episode_window_seconds > 0:
            recent = self.state.recent_incident_for_service(
                service_name=service.name,
                issue_repo=service.issue_repo,
                since=now - timedelta(seconds=self.config.episode_window_seconds),
            )
            if recent is not None and recent.issue_number is not None:
                return recent.fingerprint

        analysis = analyze_incident(incident, raw_logs)
        clean_line = strip_log_timestamp(analysis.representative_line)
        exception = EXCEPTION_RE.search(clean_line)
        if exception:
            signature = "|".join(
                [
                    service.name,
                    incident.container_name,
                    "exception",
                    exception.group(1),
                    normalize_for_key(exception.group(2)),
                ]
            )
        else:
            signature = "|".join(
                [
                    service.name,
                    incident.container_name,
                    incident.severity,
                    normalize_for_key(analysis.representative_line),
                ]
            )
        digest = hashlib.sha256(signature.encode("utf-8")).hexdigest()
        return f"episode:{service.name}:{digest}"

    def _ensure_service_labels(self, service: ServiceMetadata, labels: tuple[str, ...] | list[str]) -> list[str]:
        return self._ensure_labels(service.issue_repo, labels)

    def _notify_issue_created(
        self,
        service: ServiceMetadata,
        incident: Incident,
        analysis: IssueAnalysis,
        sanitized_line: str,
        state_key: str,
        issue: IssueResult,
        now: datetime,
    ) -> None:
        if not self.config.issue_notifications_enabled or self.issue_notifier is None:
            return

        try:
            self.issue_notifier.send_issue_created(
                service=service,
                incident=incident,
                analysis=analysis,
                issue=issue,
                sanitized_line=sanitized_line,
            )
        except Exception:
            LOGGER.exception("Failed to send SRE issue notification")

    def _ensure_labels(self, repo: str, labels: tuple[str, ...] | list[str]) -> list[str]:
        usable: list[str] = []
        for label in labels:
            try:
                self.github.ensure_label(repo=repo, name=label, color="ededed", description="Homelab SRE")
            except GitHubAPIError as exc:
                if exc.status != 403:
                    raise
                # Issues:write can still open an issue when label administration
                # is refused. Dropping the label keeps the sync on this repo.
                LOGGER.info(
                    "GitHub refused label %s on %s (%s); filing without it",
                    label,
                    repo,
                    github_failure_text(exc),
                )
                continue
            usable.append(label)
        return usable

    def _observe_lifecycle(
        self, *, family_type: str, fingerprint: str, service: ServiceMetadata, line: str, now: datetime
    ) -> Lifecycle:
        lifecycle, needs_triage = self.lifecycle.observe(
            family_type=family_type,
            fingerprint=fingerprint,
            service_name=service.name,
            title=clean_title(line),
            now=now,
            line=line,
        )
        if needs_triage:
            self.request_triage(lifecycle)
        return lifecycle

    def request_triage(self, lifecycle: Lifecycle) -> None:
        if self.triage_notifier is None:
            return
        try:
            self.triage_notifier(lifecycle)
        except Exception:
            LOGGER.exception("Could not hand %s to the triage worker", lifecycle.fingerprint)

    def _advance_fixing_when_live(self, now: datetime) -> list[Lifecycle]:
        """Moves fixing families to verifying when a matching suppression is live.

        A suppression PR is live once the running agent can load an entry that
        matches the family's service and latest line (the config bind-mount is
        updated on deploy). This starts the quiet window without a manual
        worker transition.
        """
        suppressions = load_suppressions(self.config.suppressions_path, now.date())
        if not suppressions:
            return []
        advanced: list[Lifecycle] = []
        for item in self.lifecycle.list(states=(FIXING,)):
            suppression = next(
                (
                    entry
                    for entry in suppressions
                    for line in self._family_lines(item)
                    if entry.matches(item.service_name, line)
                ),
                None,
            )
            if suppression is None:
                continue
            reason = (
                f"Suppression {suppression.id} is now live and matches this family "
                f"(expires {suppression.expires.isoformat()}), so the quiet window has started."
            )
            updated = self.lifecycle.transition(
                family_type=item.family_type,
                fingerprint=item.fingerprint,
                to_state=VERIFYING,
                actor="sre-agent",
                reason=reason,
                links={"suppression_url": item.links.get("pr_url")} if item.links.get("pr_url") else None,
                inputs={"suppression_id": suppression.id, "expires": suppression.expires.isoformat()},
                now=now,
            )
            LOGGER.info(
                "Advanced %s %s from fixing to verifying; suppression %s is live",
                item.service_name,
                item.fingerprint[:24],
                suppression.id,
            )
            advanced.append(updated)
        return advanced

    def _family_lines(self, item: Lifecycle) -> list[str]:
        lines: list[str] = []
        if item.title:
            lines.append(item.title)
        detail = self.state.get_dashboard_family(family_type=item.family_type, fingerprint=item.fingerprint)
        if detail is not None:
            if detail.summary.latest_line:
                lines.append(detail.summary.latest_line)
            for observation in detail.observations:
                if observation.representative_line:
                    lines.append(observation.representative_line)
        seen: set[str] = set()
        unique: list[str] = []
        for line in lines:
            if line not in seen:
                seen.add(line)
                unique.append(line)
        return unique

    def sweep_lifecycle(self, now: datetime | None = None) -> list[Lifecycle]:
        """Advances fixing families once their change is live, then closes
        verifying families that stayed quiet for their window and resolves the
        GitHub issue linked to each closed family."""
        now = now or self.now_func()
        self._advance_fixing_when_live(now)
        last_seen: dict[tuple[str, str], str] = {}
        with self.state._lock:
            for row in self.state.connection.execute("SELECT fingerprint, last_seen_at FROM incidents"):
                last_seen[("incident", row[0])] = row[1]
            for row in self.state.connection.execute("SELECT fingerprint, latest_seen_at FROM operational_incidents"):
                last_seen[("operational", row[0])] = row[1]
        closed = []
        for item in self.lifecycle.due_for_close(now=now, last_seen=last_seen):
            hours = item.quiet_hours or DEFAULT_QUIET_HOURS
            actions: list[dict[str, Any]] = []
            repo = item.links.get("issue_repo")
            number = item.links.get("issue_number")
            if repo and number:
                try:
                    self.github.comment_issue(
                        repo=str(repo),
                        issue_number=int(number),
                        body=agent_comment(
                            f"Verified: no new occurrences for {hours} hours after the fix. Closing.\n\n"
                            f"- Fix: {item.links.get('pr_url') or item.reason or 'see the incident trail'}"
                        ),
                    )
                    self.github.close_issue(repo=str(repo), issue_number=int(number))
                    actions.append({"type": "close_issue", "repo": repo, "issue_number": number})
                except (GitHubAPIError, OSError) as exc:
                    actions.append({"type": "close_issue_failed", "error": str(getattr(exc, "status", exc))})
            closed.append(
                self.lifecycle.transition(
                    family_type=item.family_type,
                    fingerprint=item.fingerprint,
                    to_state=CLOSED,
                    actor="sre-agent",
                    reason=f"quiet for {hours}h after the fix",
                    outcome="verified",
                    actions=actions,
                    now=now,
                )
            )
        return closed

    def catalog_health(self) -> str | None:
        """Returns why incidents cannot be routed, or None when the catalog loads."""
        try:
            self._catalog()
        except CatalogUnavailableError as exc:
            return str(exc)
        return None

    def _catalog(self) -> ServiceCatalog:
        if self.catalog_loader is not None:
            return self.catalog_loader()
        assert self.catalog is not None
        return self.catalog


def github_failure_cause(exc: BaseException) -> str:
    """Name the likely operator action for a refused GitHub write.

    A 403 from an installation token means that repository is outside the
    installation or issues are disabled there. The agent cannot change either.
    """
    if getattr(exc, "status", None) != 403:
        return ""
    return (
        "the homelab-sre GitHub App installation cannot write this repository; "
        "add the repository to the installation and enable issues there"
    )


def github_failure_text(exc: BaseException) -> str:
    if isinstance(exc, GitHubAPIError):
        message = public_github_message(exc.details)
        if message:
            return f"HTTP {exc.status} {message}"
        return f"HTTP {exc.status}"
    status = getattr(exc, "status", None)
    if isinstance(status, int):
        return f"HTTP {status}"
    return type(exc).__name__


def issue_title(service: ServiceMetadata, incident: Incident, state_key: str) -> str:
    digest = hashlib.sha256(state_key.encode("utf-8")).hexdigest()[:12]
    return f"[homelab-sre] {service.name} {incident.severity} {digest}"


def issue_body(
    service: ServiceMetadata,
    incident: Incident,
    analysis: IssueAnalysis,
    sanitized_line: str,
    bundle: DiagnosticBundle,
    dry_run: bool,
    state_key: str,
    recurrence: RecurrenceSummary,
) -> str:
    return "\n".join(
        [
            "## Summary",
            "",
            analysis.summary,
            "",
            "## Observed",
            "",
            f"- {redact_text(analysis.observed, limit=MAX_PUBLIC_LINE_CHARS)}",
            f"- Relevant redacted log line: `{sanitized_line}`",
            f"- Full local diagnostic bundle: `{bundle.reference}`",
            "",
            "## Expected",
            "",
            f"- {analysis.expected}",
            "",
            "## Incident",
            "",
            f"- SRE state fingerprint: `{state_key}`",
            f"- Fingerprint: `{incident.fingerprint}`",
            f"- Occurred at: `{incident.occurred_at}`",
            f"- Detected at: `{incident.detected_at}`",
            f"- Image: `{incident.image}`",
            f"- Matched pattern: `{incident.matched_pattern}`",
            "",
            "## Recurrence",
            "",
            recurrence_summary_lines(recurrence),
            "",
            "## Deployment Metadata",
            "",
            f"- Service: `{service.name}`",
            f"- Source repo: `{service.source_repo or 'unknown'}`",
            f"- Source path hint: `{service.source_path_hint or 'unknown'}`",
            f"- Deploy repo: `{service.deploy_repo}`",
            f"- Deploy path: `{service.deploy_path or 'unknown'}`",
            f"- Runbook: {service.runbook_url or 'none'}",
            f"- SRE dry run: `{dry_run}`",
            "",
            "## Triage",
            "",
            "homelab-incident-worker triages this family and records each step on the SRE agent's /incidents page.",
            "This issue closes automatically once a fix is deployed and the error stays quiet.",
            "",
            "## Expected Fix Discipline",
            "",
            "Start from this incident summary and use targeted code search. Do not scan the whole repo unless the evidence requires it.",
            "Keep fixes narrowly scoped to the failure. Prefer a small PR with tests or a clear validation note.",
            "State assumptions when they affect behavior, avoid speculative changes, and explain tradeoffs when choosing suppression over a fix.",
            "If downgrading or suppressing a connection error, identify the retry/backoff path and why the event is transient enough for WARN/INFO.",
        ]
    )


def issue_comment(rollup: CommentRollup, recurrence: RecurrenceSummary) -> str:
    return "\n".join(
        [
            f"Observed {rollup.count} more times since the last update.",
            "",
            f"- First repeated observation: `{rollup.first_seen_at}`",
            f"- Latest repeated observation: `{rollup.last_seen_at}`",
            f"- Latest redacted log line: `{rollup.line}`",
            f"- Latest local diagnostic bundle: `{rollup.bundle_reference}`",
            f"- Likelihood next 14 days: `{recurrence.likelihood}`",
        ]
    )


def agent_comment(body: str) -> str:
    return f"{AGENT_COMMENT_HEADER}\n\n{body}"


def analyze_incident(incident: Incident, raw_logs: str) -> IssueAnalysis:
    representative = representative_log_line(incident, raw_logs)
    clean = strip_log_timestamp(representative)
    exception = EXCEPTION_RE.search(clean)
    if exception:
        exception_type = exception.group(1)
        exception_message = exception.group(2).strip()
        return IssueAnalysis(
            summary=f"`{incident.container_name}` hit `{exception_type}` near a `{incident.severity}` log event.",
            observed=f"The service raised `{exception_type}`: {exception_message}",
            expected="The service should handle the request without raising an exception or emitting an error log.",
            representative_line=representative,
        )
    return IssueAnalysis(
        summary=f"`{incident.container_name}` emitted a `{incident.severity}` log event matched by `{incident.matched_pattern}`.",
        observed=f"The service logged: {clean}",
        expected="The service should run without unexpected ERROR/WARN log events.",
        representative_line=representative,
    )


def classify_operational_route(
    service: ServiceMetadata,
    analysis: IssueAnalysis,
) -> OperationalRoute | None:
    clean = strip_log_timestamp(analysis.representative_line)
    lower = clean.lower()

    for rule in service.operational_dependency_rules:
        pattern = rule.pattern.lower()
        if fnmatch(lower, pattern) or fnmatch(lower, f"*{pattern}*"):
            return operational_route(
                service=service,
                dependency=rule.dependency,
                reason=rule.reason,
                signature=rule.pattern,
            )

    if "homelab.client.homelabfunctionserror" in lower and "500 internal server error" in lower:
        return operational_route(
            service=service,
            dependency="homelab-functions",
            reason="homelab-functions returned 500, so the event is classified as downstream service unavailability.",
            signature="homelab.client.HomelabFunctionsError: 500 Internal Server Error",
        )

    transient_network = (
        "cannot connect" in lower
        or "connection refused" in lower
        or "temporary failure" in lower
        or "timed out" in lower
        or "timeout" in lower
    )
    if ".ui.nabu.casa" in lower and transient_network:
        return operational_route(
            service=service,
            dependency="home-assistant-cloud",
            reason="Home Assistant cloud endpoint was temporarily unreachable.",
            signature="home-assistant-cloud transient connection failure",
        )

    return None


def operational_route(
    *,
    service: ServiceMetadata,
    dependency: str,
    reason: str,
    signature: str,
) -> OperationalRoute:
    digest = hashlib.sha256(
        "|".join((service.name, dependency, normalize_for_key(signature))).encode("utf-8")
    ).hexdigest()
    return OperationalRoute(
        fingerprint=f"operational:{service.name}:{digest}",
        dependency=dependency,
        reason=reason,
    )


def representative_log_line(incident: Incident, raw_logs: str) -> str:
    for line in reversed(raw_logs.splitlines()):
        if EXCEPTION_RE.search(line):
            return line.strip()
    for line in raw_logs.splitlines():
        if incident.severity and incident.severity.upper() in line.upper():
            return line.strip()
    return incident.line.strip() or incident.normalized_line.strip() or "No representative log line captured."


def strip_log_timestamp(line: str) -> str:
    parts = line.split(maxsplit=1)
    if len(parts) == 2 and "T" in parts[0] and ":" in parts[0]:
        return parts[1].strip()
    return line.strip()


def normalize_for_key(value: str) -> str:
    normalized = strip_log_timestamp(value).lower()
    normalized = re.sub(r"https?://\S+", "<url>", normalized)
    normalized = re.sub(r"\b[a-z0-9.-]+\.(ui\.nabu\.casa|local|lan|internal)\b", "<host>", normalized)
    normalized = re.sub(r"\b[0-9a-f]{12,}\b", "<hex>", normalized)
    normalized = re.sub(r"\b[a-z0-9_-]{24,}\b", "<id>", normalized)
    normalized = re.sub(r"\s+", " ", normalized)
    return normalized.strip()


def recurrence_summary_lines(recurrence: RecurrenceSummary) -> str:
    average_gap = f"{recurrence.average_gap_seconds}s" if recurrence.average_gap_seconds is not None else "n/a"
    return "\n".join(
        [
            f"- Total observations: `{recurrence.total_count}`",
            f"- First seen: `{recurrence.first_seen_at or 'unknown'}`",
            f"- Latest seen: `{recurrence.latest_seen_at or 'unknown'}`",
            f"- Last 24h / 7d / 14d: `{recurrence.last_24h_count}` / `{recurrence.last_7d_count}` / `{recurrence.last_14d_count}`",
            f"- Average gap: `{average_gap}`",
            f"- Likelihood next 14 days: `{recurrence.likelihood}`",
        ]
    )


def limit_bytes(value: str, max_bytes: int) -> str:
    encoded = value.encode("utf-8")
    if len(encoded) <= max_bytes:
        return value
    suffix = encoded[-max_bytes:].decode("utf-8", errors="replace")
    return f"<truncated to last {max_bytes} bytes>\n{suffix}"


def safe_segment(value: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "-", value).strip(".-")
    return cleaned or "unknown"


def optional_str(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None
