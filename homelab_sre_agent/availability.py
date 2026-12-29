"""Read-only investigation for Grafana alerts that carry investigate=availability.

Grafana posts the alert here first. This module reads container state for the
local host, probe history, disk usage, and recent commits, asks the incident
worker (then a configured model) for one cause sentence, falls back to a cause
derived from the evidence, and phones Joe once. An unreachable remote host is
one phone page. It never restarts a container, deletes anything, or starts a
deploy. The phone tag matches homelab-functions so the delayed raw alert is
dropped when this notification lands first.
"""

from __future__ import annotations

import json
import logging
import os
import re
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

from .metadata import ServiceCatalog
from .redact import redact_text
from .state import StateStore, utc_now

LOGGER = logging.getLogger("homelab-sre-agent.availability")

AVAILABILITY_PATH = "/v1/alerts/availability"
WORKER_PATH = "/v1/channels/incident/availability"
GRAFANA_LINK = "https://grafana.home.feocco.com/alerting/grafana/{uid}/view"
INCIDENTS_LINK = "https://homelab-sre-agent.home.feocco.com/incidents"
UNAVAILABLE = "investigation unavailable"
SERVICE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$")
RULE_UID_RE = re.compile(r"^[a-z0-9_]{1,80}$")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
EMAIL_RE = re.compile(r"\b[^@\s]+@[^@\s]+\.[^@\s]+\b")
GITHUB_LINK_RE = re.compile(r"^https://github\.com/feocco/[A-Za-z0-9_./-]+$")

Phone = Callable[..., bool]
CauseSource = Callable[[dict[str, Any]], "Cause | None"]
Inspector = Callable[[str], dict[str, Any]]
LogReader = Callable[[str], str]
PromQuery = Callable[[str], str | None]
CommitReader = Callable[[str, str | None], list[dict[str, str]]]
DeployReader = Callable[[], list[dict[str, str]]]
DiskReader = Callable[[], dict[str, Any]]

KIND_BY_RULE = {
    "homelab_http_probe_down": "down",
    "homelab_target_down": "down",
    "homelab_container_oom": "oom",
    "homelab_container_restart": "restart",
    "homelab_root_disk_full": "disk",
}
ROOT_DISK_FILTER = '{mountpoint=~"/|/System/Volumes/Data"}'
DEPLOY_WINDOW = timedelta(minutes=45)
REPAGE_AFTER = timedelta(hours=3, minutes=45)
HOST_OUTAGE_GRACE = timedelta(minutes=15)
DEPLOY_RESTART_QUIET = timedelta(minutes=15)


@dataclass(frozen=True)
class Cause:
    kind: str
    text: str


@dataclass(frozen=True)
class AvailabilityAlert:
    status: str
    fingerprint: str
    starts_at: str
    service: str
    summary: str
    description: str
    rule_uid: str | None
    labels: dict[str, str]

    @property
    def kind(self) -> str:
        return KIND_BY_RULE.get(self.rule_uid or "", "down")

    @property
    def host(self) -> str | None:
        value = self.labels.get("host", "")
        if SERVICE_RE.fullmatch(value):
            return value
        return None

    @property
    def alert_name(self) -> str:
        return scrub(self.labels.get("alertname", ""), limit=60) or "alert"

    @property
    def title(self) -> str:
        if self.kind == "disk":
            return f"Homelab: {self.alert_name}"
        verb = {"down": "down", "restart": "restarted", "oom": "OOM-killed"}[self.kind]
        return f"Homelab: {self.service} {verb}"

    @property
    def headline(self) -> str:
        if self.kind == "disk":
            return f"{self.alert_name}."
        verb = {"down": "is down", "restart": "restarted", "oom": "was OOM-killed"}[self.kind]
        return f"{self.service} {verb}."

    @property
    def episode_key(self) -> str:
        return availability_tag(self.fingerprint, self.starts_at, "episode")

    def tag(self, status: str | None = None) -> str:
        return availability_tag(self.fingerprint, self.starts_at, status or self.status)


def availability_tag(fingerprint: str, starts_at: str, status: str) -> str:
    """Stable phone tag. Keep this in sync with homelab-functions availability_tag."""
    fp = re.sub(r"[^A-Za-z0-9]", "", fingerprint)[:32] or "unknown"
    starts = _utc_starts_token(starts_at)
    kind = status if status in {"firing", "resolved", "episode"} else "firing"
    return f"avail-{fp}-{starts}-{kind}"


def _utc_starts_token(starts_at: str) -> str:
    """UTC compact token for a parseable instant. Unparseable values keep the old token."""
    parsed = _parse_instant(starts_at)
    if parsed is None:
        return re.sub(r"[^0-9TZ]", "", re.sub(r"\.\d+", "", starts_at.upper()))[:20] or "unknown"
    return parsed.astimezone(UTC).strftime("%Y%m%dT%H%M%SZ")


def _parse_instant(value: str) -> datetime | None:
    text = value.strip()
    if not text:
        return None
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed


def scrub(value: str, *, limit: int = 180) -> str:
    text = redact_text(value, limit=limit)
    text = IPV4_RE.sub("<redacted>", text)
    text = EMAIL_RE.sub("<redacted>", text)
    return " ".join(text.split())


def parse_grafana_webhook(payload: dict[str, Any]) -> list[AvailabilityAlert]:
    status = str(payload.get("status") or "")
    alerts = payload.get("alerts")
    if status not in {"firing", "resolved"} or not isinstance(alerts, list):
        raise ValueError("Grafana webhook needs status firing or resolved and an alerts list")
    parsed: list[AvailabilityAlert] = []
    for item in alerts:
        if not isinstance(item, dict):
            continue
        raw_labels = item.get("labels")
        labels = raw_labels if isinstance(raw_labels, dict) else {}
        raw_annotations = item.get("annotations")
        annotations = raw_annotations if isinstance(raw_annotations, dict) else {}
        label_text = {str(key): str(value) for key, value in labels.items() if value is not None}
        service = _service_name(label_text)
        fingerprint = str(item.get("fingerprint") or "").strip()
        starts_at = str(item.get("startsAt") or "").strip()
        if not fingerprint or not starts_at:
            continue
        rule_uid = label_text.get("rule_uid")
        parsed.append(
            AvailabilityAlert(
                status=status,
                fingerprint=fingerprint,
                starts_at=starts_at,
                service=service,
                summary=str(annotations.get("summary") or "A service availability alert is firing."),
                description=str(annotations.get("description") or ""),
                rule_uid=rule_uid if rule_uid and RULE_UID_RE.fullmatch(rule_uid) else None,
                labels=label_text,
            )
        )
    if not parsed:
        raise ValueError("Grafana webhook did not include an alert with a fingerprint and startsAt")
    return parsed


def _service_name(labels: dict[str, str]) -> str:
    for key in ("service", "name", "job"):
        value = labels.get(key, "")
        if SERVICE_RE.fullmatch(value):
            return value
    return "service"


class AvailabilityInvestigator:
    def __init__(
        self,
        *,
        state: StateStore,
        catalog: ServiceCatalog | None = None,
        catalog_loader: Callable[[], ServiceCatalog] | None = None,
        inspect_container: Inspector | None = None,
        read_logs: LogReader | None = None,
        query_prometheus: PromQuery | None = None,
        read_commits: CommitReader | None = None,
        read_deploys: DeployReader | None = None,
        read_disk: DiskReader | None = None,
        ask_worker: CauseSource | None = None,
        ask_model: CauseSource | None = None,
        phone: Phone,
        record_ledger: Phone | None = None,
        now_func: Callable[[], datetime] | None = None,
        local_host: str = "macmini",
    ) -> None:
        self.state = state
        self.catalog = catalog
        self.catalog_loader = catalog_loader
        self.inspect_container = inspect_container
        self.read_logs = read_logs
        self.query_prometheus = query_prometheus
        self.read_commits = read_commits
        self.read_deploys = read_deploys
        self.read_disk = read_disk
        self.ask_worker = ask_worker
        self.ask_model = ask_model
        self.phone = phone
        self.record_ledger = record_ledger
        self.now_func = now_func or utc_now
        self.local_host = local_host
        self._host_page_lock = threading.Lock()

    def handle(self, payload: dict[str, Any], *, background: bool = True) -> dict[str, Any]:
        alerts = parse_grafana_webhook(payload)
        results = []
        for alert in alerts:
            if alert.status == "resolved":
                results.append(self._handle_resolved(alert, background=background))
            else:
                results.append(self._handle_firing(alert, background=background))
        return {"ok": True, "alerts": results}

    def _handle_firing(self, alert: AvailabilityAlert, *, background: bool) -> dict[str, Any]:
        claimed = self.state.claim_availability_episode(alert.episode_key, alert.service, self.now_func())
        if not claimed:
            row = self.state.get_availability_episode(alert.episode_key)
            if row is None or (row["firing_notified_at"] and not self._repage_due(row["firing_notified_at"])):
                return {"service": alert.service, "status": "duplicate", "tag": alert.tag("firing")}
        if background:
            threading.Thread(
                target=self._investigate_and_notify,
                args=(alert,),
                name=f"availability-{alert.service}",
                daemon=True,
            ).start()
            return {"service": alert.service, "status": "accepted", "tag": alert.tag("firing")}
        self._investigate_and_notify(alert)
        return {"service": alert.service, "status": "notified", "tag": alert.tag("firing")}

    def _repage_due(self, notified_at: str) -> bool:
        """Grafana repeats a firing alert every 4 hours. Investigate it again once the last push is that old.

        homelab-functions decides whether the phone rings: an answered episode never pages again.
        """
        notified = _parse_time(notified_at)
        return notified is not None and self.now_func() - notified >= REPAGE_AFTER

    def _handle_resolved(self, alert: AvailabilityAlert, *, background: bool) -> dict[str, Any]:
        self.state.claim_availability_episode(alert.episode_key, alert.service, self.now_func())
        row = self.state.get_availability_episode(alert.episode_key)
        if row is not None and row["resolve_notified_at"]:
            return {"service": alert.service, "status": "duplicate", "tag": alert.tag("resolved")}
        if row is not None and _episode_quiet(row):
            if self._record_resolved(alert, row):
                return {"service": alert.service, "status": "recorded", "tag": alert.tag("resolved")}
            return {"service": alert.service, "status": "resolve_pending", "tag": alert.tag("resolved")}
        if row is not None and row["firing_notified_at"]:
            self._send_resolve(alert)
            return {"service": alert.service, "status": "resolved", "tag": alert.tag("resolved")}
        self.state.update_availability_episode(alert.episode_key, resolve_pending=1)
        if not background:
            return {"service": alert.service, "status": "resolve_pending", "tag": alert.tag("resolved")}
        return {"service": alert.service, "status": "resolve_pending", "tag": alert.tag("resolved")}

    def _investigate_and_notify(self, alert: AvailabilityAlert) -> None:
        try:
            evidence = collect_evidence(
                alert,
                catalog=self._catalog(),
                inspect_container=self.inspect_container,
                read_logs=self.read_logs,
                query_prometheus=self.query_prometheus,
                read_commits=self.read_commits,
                read_deploys=self.read_deploys,
                read_disk=self.read_disk,
                local_host=self.local_host,
            )
            cause = self._cause(evidence)
            if evidence.get("host_unreachable"):
                self._notify_unreachable_host(alert, cause, evidence)
                return
            quiet = self._quiet_deploy_restart(alert, evidence)
            if quiet:
                evidence["quiet_deploy"] = True
                try:
                    self._remember(alert, cause, evidence)
                    message = unavailable_message(alert) if cause is None else firing_message(alert, cause, evidence)
                    self._record_quietly(alert, message)
                except Exception:
                    LOGGER.exception("Planned restart of %s stayed quiet", alert.service)
                return
            self._remember(alert, cause, evidence)
            message = unavailable_message(alert) if cause is None else firing_message(alert, cause, evidence)
            sent = self.phone(
                title=alert.title,
                message=message,
                tag=alert.tag("firing"),
            )
            if sent:
                self.state.update_availability_episode(
                    alert.episode_key,
                    firing_notified_at=self.now_func().isoformat(timespec="seconds"),
                )
            row = self.state.get_availability_episode(alert.episode_key)
            if sent and row is not None and row["resolve_pending"] and not row["resolve_notified_at"]:
                self._send_resolve(alert)
        except Exception:
            LOGGER.exception("Availability investigation failed for %s", alert.service)
            self._send_unavailable(alert)

    def _remember(self, alert: AvailabilityAlert, cause: Cause | None, evidence: dict[str, Any]) -> None:
        self.state.update_availability_episode(
            alert.episode_key,
            cause=cause.text if cause else None,
            evidence_json=_evidence_json(evidence),
        )

    def _quiet_deploy_restart(self, alert: AvailabilityAlert, evidence: dict[str, Any]) -> bool:
        """A restart alert for a container a deploy recreated does not page.

        The deploy run started within the last 15 minutes and within 45 minutes
        before this container's start, and Docker did not restart it (a restart
        count above 0 is a crash). A health check that has already failed still
        pages. A probe sample taken at the recreate does not: the container has
        just started, and a probe that stays down is the probe-down alert.
        """
        if alert.kind != "restart" or self.record_ledger is None:
            return False
        container = evidence.get("container")
        if not isinstance(container, dict) or container.get("status") != "running":
            return False
        restarts = container.get("restart_count")
        if isinstance(restarts, int) and restarts > 0:
            return False
        if container.get("health") not in (None, "", "healthy", "starting"):
            return False
        deploy = evidence.get("restart_deploy")
        if not isinstance(deploy, dict):
            return False
        started = _parse_time(deploy.get("at"))
        if started is None:
            return False
        age = self.now_func() - started
        return timedelta(0) <= age <= DEPLOY_RESTART_QUIET

    def _record_quietly(self, alert: AvailabilityAlert, message: str) -> bool:
        """Claim the firing tag without a push. One planned restart is one ledger row.

        The ledger dedupes a repeated firing tag, which is what the raw fallback
        would send. Writing the resolved tag as well inserts a second row with
        the same message. resolve_notified_at is the existing gate that drops
        the resolve webhook, so that tag is not recorded again.
        A failed write does not fall through to the phone.
        """
        recorded = self._record_tag(alert.title, message, alert.tag("firing"))
        if not recorded:
            return False
        now = self.now_func().isoformat(timespec="seconds")
        self.state.update_availability_episode(
            alert.episode_key,
            firing_notified_at=now,
            resolve_notified_at=now,
            resolve_pending=0,
        )
        LOGGER.info("Deploy restart of %s recorded without a phone push", alert.service)
        return True

    def _record_resolved(self, alert: AvailabilityAlert, row: Any) -> bool:
        cause = str(row["cause"] or "").strip() or scrub(alert.summary, limit=200)
        recorded = self._record_tag(alert.title, cause, alert.tag("resolved"))
        if recorded:
            self.state.update_availability_episode(
                alert.episode_key,
                resolve_notified_at=self.now_func().isoformat(timespec="seconds"),
                resolve_pending=0,
            )
        return recorded

    def _record_tag(self, title: str, message: str, tag: str) -> bool:
        assert self.record_ledger is not None
        try:
            return bool(self.record_ledger(title=title, message=message, tag=tag))
        except Exception:
            LOGGER.exception("Recording %s without a phone push failed", tag)
            return False

    def _notify_unreachable_host(self, alert: AvailabilityAlert, cause: Cause | None, evidence: dict[str, Any]) -> None:
        """One phone page for every service alert on a host whose probes are all down.

        The phone tag is the host outage, stored on that episode, so a 4 hour
        repeat is the same tag homelab-functions already dedupes. Each service
        tag is recorded on the ledger so its raw fallback does not also page.
        """
        host = str(evidence.get("host") or alert.host or "")
        title = f"Homelab: {host} unreachable"
        message = host_unreachable_message(alert, cause, evidence) if cause is not None else unavailable_message(alert)
        self._remember(alert, cause, evidence)
        with self._host_page_lock:
            key = f"host-unreachable:{host}"
            self.state.claim_availability_episode(key, host, self.now_func())
            row = self.state.get_availability_episode(key)
            if row is not None and _host_page_still_open(row, alert, repage_due=self._repage_due):
                self._quiet_host_sibling(alert, title, message)
                return
            new_outage = row is None or _host_outage_is_new(row, alert)
            tag = None if new_outage else _stored_phone_tag(row)
            anchor = None if new_outage else _stored_anchor(row)
            if not tag:
                tag = availability_tag(f"host-{host}", alert.starts_at, "firing")
            if not anchor:
                anchor = alert.starts_at
            sent = self.phone(title=title, message=message, tag=tag)
            if not sent:
                return
            now = self.now_func().isoformat(timespec="seconds")
            self.state.update_availability_episode(
                key,
                firing_notified_at=now,
                evidence_json=json.dumps({"anchor": anchor, "phone_tag": tag}, sort_keys=True),
            )
            self.state.update_availability_episode(alert.episode_key, firing_notified_at=now)
            self._record_service_tag(alert, title, message)

    def _quiet_host_sibling(self, alert: AvailabilityAlert, title: str, message: str) -> None:
        """Claim this service's firing tag without a second phone page for the same host."""
        if not self._record_service_tag(alert, title, message):
            return
        now = self.now_func().isoformat(timespec="seconds")
        self.state.update_availability_episode(
            alert.episode_key,
            firing_notified_at=now,
            resolve_notified_at=now,
            resolve_pending=0,
        )

    def _record_service_tag(self, alert: AvailabilityAlert, title: str, message: str) -> bool:
        """Claim the service tag. No ledger means there is no raw fallback to claim."""
        if self.record_ledger is None:
            return True
        return self._record_tag(title, message, alert.tag("firing"))

    def _cause(self, evidence: dict[str, Any]) -> Cause | None:
        if evidence.get("host_unreachable"):
            return cause_from_evidence(evidence)
        for ask in (self.ask_worker, self.ask_model):
            if ask is None:
                continue
            try:
                found = ask(evidence)
            except Exception:
                LOGGER.info("Availability cause source failed for %s", evidence.get("service"))
                continue
            if found is not None and found.text:
                return Cause(
                    kind=found.kind if found.kind in {"concrete", "suspected"} else "suspected",
                    text=scrub(found.text, limit=240),
                )
        return cause_from_evidence(evidence)

    def _send_resolve(self, alert: AvailabilityAlert) -> None:
        row = self.state.get_availability_episode(alert.episode_key)
        message = resolve_message(alert, row, self.now_func())
        host = _unreachable_host_name(str(row["cause"]) if row is not None and row["cause"] else "")
        if host:
            title = f"Homelab: {host} is back"
        elif alert.kind == "disk":
            title = f"Homelab: {alert.alert_name} cleared"
        else:
            title = f"Homelab: {alert.service} is back"
        sent = self.phone(title=title, message=message, tag=alert.tag("resolved"))
        if sent:
            self.state.update_availability_episode(
                alert.episode_key,
                resolve_notified_at=self.now_func().isoformat(timespec="seconds"),
                resolve_pending=0,
            )

    def _send_unavailable(self, alert: AvailabilityAlert) -> None:
        sent = self.phone(
            title=alert.title,
            message=unavailable_message(alert),
            tag=alert.tag("firing"),
        )
        if sent:
            self.state.update_availability_episode(
                alert.episode_key,
                firing_notified_at=self.now_func().isoformat(timespec="seconds"),
            )

    def _catalog(self) -> ServiceCatalog | None:
        if self.catalog is not None:
            return self.catalog
        if self.catalog_loader is None:
            return None
        try:
            return self.catalog_loader()
        except Exception:
            LOGGER.info("Service catalog unavailable during availability investigation")
            return None


def collect_evidence(
    alert: AvailabilityAlert,
    *,
    catalog: ServiceCatalog | None,
    inspect_container: Inspector | None,
    read_logs: LogReader | None,
    query_prometheus: PromQuery | None,
    read_commits: CommitReader | None,
    read_deploys: DeployReader | None,
    read_disk: DiskReader | None = None,
    local_host: str = "macmini",
) -> dict[str, Any]:
    host = alert.host
    remote = bool(host) and host != local_host
    if remote:
        inspect_container = None
        read_logs = None
        read_disk = None
    if alert.kind == "disk":
        evidence = collect_disk_evidence(alert, query_prometheus=query_prometheus, read_disk=read_disk)
        return _with_host(evidence, host=host, local_host=local_host, unreachable=False, count=None, signal=None)
    meta = _metadata(catalog, alert.service)
    containers = meta[0] if meta else (alert.service,)
    # The alert's name label is one container. A sibling that is merely running
    # has its own start time and would hide the container that just came up.
    if alert.service in containers:
        containers = (alert.service,)
    source_repo = meta[1] if meta else None
    deploy_path = meta[2] if meta else f"services/{alert.service}"
    container = _first_container(containers, inspect_container)
    last_log = ""
    if container and container.get("status") not in {None, "absent", "unavailable"} and read_logs is not None:
        try:
            last_log = _last_line(read_logs(str(container.get("name") or alert.service)))
        except Exception:
            last_log = ""
    probe_success = _query(query_prometheus, _probe_expr("probe_success", alert.service, host), alert.service)
    probe_status = _query(query_prometheus, _probe_expr("probe_http_status_code", alert.service, host), alert.service)
    app_commit = _first_commit(read_commits, source_repo, None)
    config_commit = _first_commit(read_commits, "feocco/homelab-config", deploy_path)
    deploys = _recent_deploys(read_deploys)
    deploy = deploys[0] if deploys else None
    unreachable = False
    count: int | None = None
    signal: str | None = None
    if remote and alert.kind == "down" and host:
        unreachable, count, signal = _host_reachability(query_prometheus, host)
    return _with_host(
        {
            "kind": alert.kind,
            "service": alert.service,
            "alert_started_at": alert.starts_at,
            "restart_deploy": _deploy_before_start(container, deploys),
            "summary": scrub(alert.summary, limit=200),
            "container": container,
            "probe_success": probe_success,
            "probe_http_status": probe_status,
            "last_log": last_log,
            "app_commit": app_commit,
            "config_commit": config_commit,
            "deploy_run": deploy,
        },
        host=host,
        local_host=local_host,
        unreachable=unreachable,
        count=count,
        signal=signal,
    )


def cause_from_evidence(evidence: dict[str, Any]) -> Cause | None:
    if evidence.get("host_unreachable"):
        return _unreachable_cause(evidence)
    service = str(evidence.get("service") or "service")
    if evidence.get("kind") == "disk":
        return disk_cause(evidence)
    container = evidence.get("container") if isinstance(evidence.get("container"), dict) else None
    status_code = evidence.get("probe_http_status")
    remote_host = _remote_host(evidence)
    if container and evidence.get("kind") in {"restart", "oom"} and container.get("status") == "running":
        return restart_cause(service, evidence, container)
    if container and not (remote_host and str(container.get("status") or "") == "absent"):
        status = str(container.get("status") or "")
        exit_code = container.get("exit_code")
        restarts = container.get("restart_count")
        restart_text = f", {restarts} restarts" if isinstance(restarts, int) and restarts else ""
        if status == "absent":
            return Cause("concrete", f"container {service} is not on this host, so nothing answers its health check.")
        if status not in {"running", "unavailable", ""} and container.get("oom_killed"):
            code = exit_code if isinstance(exit_code, int) else "unknown"
            return Cause("concrete", f"container {service} was OOM-killed (exit {code}{restart_text}).")
        if status not in {"running", "unavailable", "", "unknown"}:
            code = exit_code if isinstance(exit_code, int) else "unknown"
            return Cause("concrete", f"container {service} exited with code {code}{restart_text}.")
        if status == "running" and status_code not in {None, "", "0", "200"}:
            return Cause("concrete", f"container {service} is running and the probe got HTTP {status_code}.")
        if status == "running" and str(evidence.get("probe_success") or "") == "0":
            return Cause("suspected", f"container {service} is running but the health probe is failing.")
    if remote_host:
        if status_code not in {None, "", "0", "200"}:
            return Cause("concrete", f"{service} on {remote_host} failed its health probe with HTTP {status_code}.")
        if str(evidence.get("probe_success") or "") == "0":
            return Cause("suspected", f"{service} on {remote_host} is failing its health probe.")
        return None
    if status_code not in {None, "", "0", "200"}:
        return Cause("concrete", f"{service} failed its health probe with HTTP {status_code}.")
    if str(evidence.get("probe_success") or "") == "0":
        return Cause("suspected", f"{service} is failing its health probe.")
    return None


def resolve_message(alert: AvailabilityAlert, row: Any, now: datetime) -> str:
    """Recovery text. The recorded cause is the reason. An unreachable host says that host is back."""
    cause = ""
    if row is not None and row["cause"]:
        cause = str(row["cause"]).strip()
    host = _unreachable_host_name(cause)
    if host:
        return f"host {host} is back."
    if not cause:
        cause = scrub(alert.summary, limit=200)
    if alert.kind == "disk":
        return f"{alert.alert_name} cleared. Reason: {cause}."
    duration = ""
    if alert.kind == "down":
        started = _parse_time(alert.starts_at)
        if started is not None:
            minutes = max(0, round((now - started).total_seconds() / 60))
            duration = f" It was down {minutes} min."
    return f"{alert.service} is back. Reason: {cause}.{duration}"


def firing_message(alert: AvailabilityAlert, cause: Cause, evidence: dict[str, Any]) -> str:
    label = "Cause" if cause.kind == "concrete" else "Suspected cause"
    lines = [alert.headline, f"{label}: {scrub(cause.text, limit=240)}"]
    evidence_lines = _evidence_lines(evidence)
    if evidence_lines:
        lines.append("Evidence: " + "; ".join(evidence_lines))
    lines.extend(_links(alert, evidence))
    return "\n".join(lines)


def host_unreachable_message(alert: AvailabilityAlert, cause: Cause, evidence: dict[str, Any]) -> str:
    lines = [scrub(cause.text, limit=240)]
    evidence_lines = _evidence_lines(evidence)
    if evidence_lines:
        lines.append("Evidence: " + "; ".join(evidence_lines))
    lines.extend(_links(alert, evidence))
    return "\n".join(lines)


def unavailable_message(alert: AvailabilityAlert) -> str:
    lines = [f"{alert.service}: {scrub(alert.summary, limit=200)}"]
    if alert.description:
        lines.append(scrub(alert.description, limit=300))
    lines.append(UNAVAILABLE)
    return "\n".join(lines)


def _evidence_lines(evidence: dict[str, Any]) -> list[str]:
    lines: list[str] = []
    if evidence.get("probe_http_status") not in {None, "", "0"}:
        lines.append(f"probe HTTP {evidence['probe_http_status']}")
    elif str(evidence.get("probe_success") or "") == "0":
        lines.append("probe failing")
    last_log = evidence.get("last_log")
    if isinstance(last_log, str) and last_log:
        lines.append(f"last log: {last_log}")
    for key, label in (("app_commit", "app commit"), ("config_commit", "config commit")):
        commit = evidence.get(key)
        if isinstance(commit, dict) and commit.get("sha"):
            when = commit.get("date") or "unknown date"
            lines.append(f"{label} {commit['sha']} {when}")
    deploy = evidence.get("deploy_run")
    if isinstance(deploy, dict) and deploy.get("conclusion"):
        lines.append(f"latest deploy {deploy['conclusion']} {deploy.get('date') or ''}".strip())
    return lines[:5]


def _links(alert: AvailabilityAlert, evidence: dict[str, Any]) -> list[str]:
    links = []
    if alert.rule_uid:
        links.append(GRAFANA_LINK.format(uid=alert.rule_uid))
    links.append(INCIDENTS_LINK)
    deploy = evidence.get("restart_deploy") or evidence.get("deploy_run")
    if isinstance(deploy, dict) and isinstance(deploy.get("url"), str) and GITHUB_LINK_RE.match(deploy["url"]):
        links.append(deploy["url"])
    return links


def _metadata(catalog: ServiceCatalog | None, service: str) -> tuple[tuple[str, ...], str | None, str | None] | None:
    if catalog is None:
        return None
    for item in catalog.services:
        if item.name == service or service in item.containers:
            names = item.containers or (service,)
            return names, item.source_repo, item.deploy_path or f"services/{item.name}"
    return None


def _first_container(names: tuple[str, ...], inspect_container: Inspector | None) -> dict[str, Any] | None:
    if inspect_container is None:
        return None
    found: dict[str, Any] | None = None
    for name in names:
        try:
            inspected = inspect_container(name)
        except Exception:
            continue
        if not isinstance(inspected, dict):
            continue
        found = inspected
        if inspected.get("status") not in {"absent", "unavailable"}:
            return inspected
    return found


def _host_page_still_open(row: Any, alert: AvailabilityAlert, *, repage_due: Callable[[str], bool]) -> bool:
    """The host was paged for this outage, and the 4 hour repeat is not due yet."""
    notified_at = row["firing_notified_at"]
    if not notified_at:
        return False
    if _host_outage_is_new(row, alert):
        return False
    return not repage_due(str(notified_at))


def _host_outage_is_new(row: Any, alert: AvailabilityAlert) -> bool:
    """A start more than 15 minutes after this outage's first start is a new outage.

    Grafana can fire series from one host a minute apart. A repeat keeps the original startsAt.
    """
    notified_at = row["firing_notified_at"] if row is not None else None
    if not notified_at:
        return False
    started = _parse_time(alert.starts_at)
    anchor = _parse_time(_stored_anchor(row) or "")
    if anchor is None:
        anchor = _parse_time(str(notified_at))
    if started is None or anchor is None:
        return False
    return started > anchor + HOST_OUTAGE_GRACE


def _host_episode_evidence(row: Any) -> dict[str, Any]:
    raw = row["evidence_json"] if row is not None else None
    if not isinstance(raw, str) or not raw:
        return {}
    try:
        evidence = json.loads(raw)
    except json.JSONDecodeError:
        return {}
    return evidence if isinstance(evidence, dict) else {}


def _stored_phone_tag(row: Any) -> str | None:
    tag = _host_episode_evidence(row).get("phone_tag")
    if isinstance(tag, str) and tag.startswith("avail-") and tag.endswith("-firing"):
        return tag
    return None


def _stored_anchor(row: Any) -> str | None:
    anchor = _host_episode_evidence(row).get("anchor")
    if isinstance(anchor, str) and _parse_time(anchor) is not None:
        return anchor
    return None


def _unreachable_host_name(cause: str) -> str | None:
    if not cause.startswith("host ") or " is unreachable:" not in cause:
        return None
    words = cause.split()
    if len(words) < 2 or not SERVICE_RE.fullmatch(words[1]):
        return None
    return words[1]


def _probe_expr(metric: str, service: str, host: str | None) -> str:
    labels = f'job="blackbox-http",service="{service}"'
    if host:
        labels = f'{labels},host="{host}"'
    return f"{metric}{{{labels}}}"


def _with_host(
    evidence: dict[str, Any],
    *,
    host: str | None,
    local_host: str,
    unreachable: bool,
    count: int | None,
    signal: str | None,
) -> dict[str, Any]:
    if not host:
        return evidence
    evidence["host"] = host
    evidence["local_host"] = local_host
    evidence["host_unreachable"] = unreachable
    evidence["host_probe_count"] = count
    if signal:
        evidence["host_signal"] = signal
    return evidence


def _remote_host(evidence: dict[str, Any]) -> str | None:
    host = evidence.get("host")
    if not isinstance(host, str) or not host:
        return None
    local = evidence.get("local_host")
    if not isinstance(local, str) or not local:
        local = "macmini"
    if host == local:
        return None
    return host


def _host_reachability(query_prometheus: PromQuery | None, host: str) -> tuple[bool, int | None, str | None]:
    count, down = _signal_down(query_prometheus, host, "probe_success")
    if down and count is not None:
        return True, count, "probe"
    if count is None or count == 0:
        up_count, up_down = _signal_down(query_prometheus, host, "up")
        if up_down and up_count is not None:
            return True, up_count, "up"
        return False, up_count if isinstance(up_count, int) else count, None
    return False, count, None


def _signal_down(query_prometheus: PromQuery | None, host: str, metric: str) -> tuple[int | None, bool]:
    count_text = _query(query_prometheus, f'count({metric}{{host="{host}"}})', host)
    count = _parse_int(count_text)
    if count is None or count <= 0:
        return count, False
    max_text = _query(query_prometheus, f'max({metric}{{host="{host}"}})', host)
    return count, _number(max_text) == 0


def _parse_int(value: str | None) -> int | None:
    if value is None:
        return None
    try:
        return int(value)
    except ValueError:
        return None


def _unreachable_cause(evidence: dict[str, Any]) -> Cause:
    host = str(evidence.get("host") or "host")
    count = evidence.get("host_probe_count")
    number = count if isinstance(count, int) else 0
    started = re.sub(r"\.\d+", "", str(evidence.get("alert_started_at") or ""))
    if evidence.get("host_signal") == "up":
        text = (
            f"host {host} is unreachable: all {number} of its up targets are down since {started}; "
            "check power and network on the host."
        )
    else:
        text = (
            f"host {host} is unreachable: all {number} of its probes are failing since {started}; "
            "check power and network on the host."
        )
    return Cause("concrete", text)


def _query(query_prometheus: PromQuery | None, expr: str, service: str) -> str | None:
    if query_prometheus is None or not SERVICE_RE.fullmatch(service):
        return None
    try:
        value = query_prometheus(expr)
    except Exception:
        return None
    if value is None:
        return None
    number = _number(value)
    if number is not None:
        # Prometheus returns about 17 digits. scrub() would cut them to
        # "69.2703371542...", which no longer parses as a number.
        return f"{number:.1f}".rstrip("0").rstrip(".")
    return scrub(str(value), limit=16) or None


def _first_commit(read_commits: CommitReader | None, repo: str | None, path: str | None) -> dict[str, str] | None:
    if read_commits is None or not repo or not repo.startswith("feocco/"):
        return None
    try:
        commits = read_commits(repo, path)
    except Exception:
        return None
    if not commits:
        return None
    commit = commits[0]
    sha = re.sub(r"[^0-9a-f]", "", str(commit.get("sha") or "").lower())[:7]
    if not sha:
        return None
    return {
        "sha": sha,
        "date": str(commit.get("date") or "")[:10],
        "subject": scrub(str(commit.get("subject") or ""), limit=80),
        "url": str(commit.get("url") or ""),
    }


def _recent_deploys(read_deploys: DeployReader | None) -> list[dict[str, str]]:
    if read_deploys is None:
        return []
    try:
        runs = read_deploys()
    except Exception:
        return []
    found = []
    for run in runs or []:
        url = str(run.get("url") or "")
        found.append(
            {
                "conclusion": scrub(str(run.get("conclusion") or "unknown"), limit=20),
                "date": str(run.get("date") or "")[:10],
                "at": str(run.get("date") or ""),
                "url": url if GITHUB_LINK_RE.match(url) else "",
                "sha": re.sub(r"[^0-9a-f]", "", str(run.get("sha") or "").lower())[:7],
            }
        )
    return found


def _deploy_before_start(container: dict[str, Any] | None, deploys: list[dict[str, str]]) -> dict[str, Any] | None:
    """The deploy run that began within 45 minutes before the container's latest start."""
    started = _parse_time(container.get("started_at")) if container else None
    if started is None:
        return None
    for run in deploys:
        created = _parse_time(run.get("at"))
        if created is not None and created <= started <= created + DEPLOY_WINDOW:
            return {**run, "minutes_before_start": round((started - created).total_seconds() / 60)}
    return None


def _evidence_json(evidence: dict[str, Any]) -> str:
    """The quiet flag stays in the first bytes. The column is cut at 8000, and a cut must not page."""
    body = json.dumps(evidence, sort_keys=True)
    if evidence.get("quiet_deploy") is True:
        body = '{"quiet_deploy": true, ' + body[1:]
    return body[:8000]


def _episode_quiet(row: Any) -> bool:
    raw = row["evidence_json"] if row is not None else None
    if not isinstance(raw, str) or not raw:
        return False
    if raw.startswith('{"quiet_deploy": true'):
        return True
    try:
        evidence = json.loads(raw)
    except json.JSONDecodeError:
        return False
    return isinstance(evidence, dict) and evidence.get("quiet_deploy") is True


def claim_ledger(
    record: Callable[[], bool],
    *,
    attempts: int = 8,
    pause: Callable[[float], None] = time.sleep,
) -> bool:
    """Retry a ledger write. The broker can be the container that just restarted."""
    for attempt in range(max(1, attempts)):
        try:
            if record():
                return True
        except Exception:
            LOGGER.exception("Ledger record failed")
        if attempt + 1 < attempts:
            pause(2)
    return False


def _parse_time(value: object) -> datetime | None:
    if not isinstance(value, str) or len(value) < 19:
        return None
    try:
        parsed = datetime.fromisoformat(value[:19] + "+00:00")
    except ValueError:
        return None
    return parsed


def _last_line(text: str) -> str:
    for line in reversed(text.splitlines()):
        cleaned = scrub(line, limit=140)
        if cleaned:
            return cleaned
    return ""


def restart_cause(service: str, evidence: dict[str, Any], container: dict[str, Any]) -> Cause | None:
    """Why a container that is running again was restarted. Docker restarts are counted, a deploy recreate is not."""
    started = _parse_time(container.get("started_at"))
    alerted = _parse_time(evidence.get("alert_started_at"))
    restarts = container.get("restart_count")
    oom = evidence.get("kind") == "oom"
    when = ""
    if started is not None and alerted is not None:
        minutes = max(0, round((alerted - started).total_seconds() / 60))
        when = f" {minutes} min before this alert" if minutes else " just before this alert"
    if isinstance(restarts, int) and restarts > 0:
        what = "was OOM-killed and Docker restarted it" if oom else "crashed and Docker restarted it"
        return Cause("concrete", f"{service} {what} {restarts} times; the latest start was{when or ' recent'}.")
    deploy = evidence.get("restart_deploy")
    if isinstance(deploy, dict):
        minutes = deploy.get("minutes_before_start")
        lead = "OOM alert: " if oom else ""
        return Cause(
            "suspected",
            f"{lead}{service} was recreated {minutes} min after a deploy run started ({deploy.get('conclusion')}), so this restart most likely came from that deploy.",
        )
    if started is None:
        return None
    lead = "OOM alert: " if oom else ""
    return Cause(
        "suspected",
        f"{lead}{service} was recreated{when}, with no crash restarts and no deploy run near it, so a manual recreate or a Docker or host restart is likely.",
    )


def collect_disk_evidence(
    alert: AvailabilityAlert,
    *,
    query_prometheus: PromQuery | None,
    read_disk: DiskReader | None,
) -> dict[str, Any]:
    free = f"node_filesystem_avail_bytes{ROOT_DISK_FILTER}"
    size = f"node_filesystem_size_bytes{ROOT_DISK_FILTER}"
    pct = f"max(100 * (1 - {free} / {size}))"
    disk: dict[str, Any] = {
        "used_pct": _query(query_prometheus, pct, alert.service),
        "used_pct_1d_ago": _query(
            query_prometheus, f"max(100 * (1 - ({free} offset 1d) / ({size} offset 1d)))", alert.service
        ),
        "used_gb": _query(query_prometheus, f"max(({size} - {free}) / 1e9)", alert.service),
    }
    docker: dict[str, Any] | None = None
    if read_disk is not None:
        try:
            docker = read_disk()
        except Exception:
            docker = None
    return {
        "kind": "disk",
        "service": alert.service,
        "alert_started_at": alert.starts_at,
        "summary": scrub(alert.summary, limit=200),
        "disk": disk,
        "docker_disk": docker,
    }


def _mapping(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _number(value: object) -> float | None:
    try:
        number = float(str(value))
    except ValueError:
        return None
    return number if number == number else None


def disk_cause(evidence: dict[str, Any]) -> Cause | None:
    disk = _mapping(evidence.get("disk"))
    used_pct = _number(disk.get("used_pct"))
    if used_pct is None:
        return None
    parts = [f"The root disk is {used_pct:.0f}% full"]
    yesterday = _number(disk.get("used_pct_1d_ago"))
    if yesterday is not None:
        parts[0] += f" ({yesterday:.0f}% a day ago)"
    used_gb = _number(disk.get("used_gb"))
    if used_gb is not None:
        parts[0] += f", {used_gb:.0f} GB used"
    docker = _mapping(evidence.get("docker_disk"))
    if not docker:
        return Cause("suspected", parts[0] + ". Docker usage could not be read.")
    total = _number(docker.get("total_gb")) or 0.0
    detail = (
        f"Docker holds {total:.0f} GB: images {_number(docker.get('images_gb')) or 0:.0f} "
        f"({_number(docker.get('images_unused_gb')) or 0:.0f} unused), "
        f"volumes {_number(docker.get('volumes_gb')) or 0:.0f}, "
        f"build cache {_number(docker.get('build_cache_gb')) or 0:.0f}"
    )
    parts.append(detail)
    if used_gb is not None and used_gb > 0:
        parts.append(f"{max(used_gb - total, 0):.0f} GB is outside Docker")
    explained = used_gb is not None and used_gb > 0 and total >= 0.5 * used_gb
    return Cause("concrete" if explained else "suspected", ". ".join(parts) + ".")


def ask_worker_cause(
    evidence: dict[str, Any],
    *,
    base_url: str | None,
    token: str | None,
    timeout: float,
    opener: Callable[..., Any] = urlopen,
) -> Cause | None:
    if not base_url or not token:
        return None
    body = json.dumps({"evidence": evidence}).encode("utf-8")
    request = Request(
        f"{base_url.rstrip('/')}{WORKER_PATH}",
        data=body,
        method="POST",
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
    )
    try:
        with opener(request, timeout=timeout) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except (HTTPError, URLError, TimeoutError, json.JSONDecodeError, OSError):
        return None
    return _cause_from_payload(payload)


def ask_model_cause(
    evidence: dict[str, Any],
    *,
    timeout: float,
    opener: Callable[..., Any] = urlopen,
) -> Cause | None:
    key = os.environ.get("AVAILABILITY_LLM_API_KEY") or os.environ.get("XAI_API_KEY")
    if key is None or not key.strip() or key.strip() == "replace_me":
        return None
    base = os.environ.get("AVAILABILITY_LLM_BASE_URL", "https://api.x.ai/v1").rstrip("/")
    model = os.environ.get("AVAILABILITY_MODEL", "grok-4.7")
    prompt = (
        "Investigate this homelab outage. Reply with JSON only: "
        '{"kind":"concrete" or "suspected","cause":"one sentence naming the service and the reason"}. '
        "kind is concrete only when the evidence shows the reason directly. "
        "Do not include addresses, tokens, or hostnames outside home.feocco.com. "
        "You cannot restart or deploy anything.\n" + json.dumps(evidence, sort_keys=True)
    )
    body = json.dumps(
        {
            "model": model,
            "temperature": 0,
            "messages": [{"role": "user", "content": prompt}],
        }
    ).encode("utf-8")
    request = Request(
        f"{base}/chat/completions",
        data=body,
        method="POST",
        headers={"Authorization": f"Bearer {key.strip()}", "Content-Type": "application/json"},
    )
    try:
        with opener(request, timeout=timeout) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except (HTTPError, URLError, TimeoutError, json.JSONDecodeError, OSError):
        return None
    content = ""
    choices = payload.get("choices") if isinstance(payload, dict) else None
    if isinstance(choices, list) and choices:
        message = choices[0].get("message") if isinstance(choices[0], dict) else None
        if isinstance(message, dict):
            content = str(message.get("content") or "")
    return _cause_from_text(content)


def _cause_from_payload(payload: Any) -> Cause | None:
    if not isinstance(payload, dict):
        return None
    return _cause_from_mapping(payload)


def _cause_from_text(content: str) -> Cause | None:
    text = content.strip()
    if text.startswith("```"):
        text = text.strip("`")
        text = text.removeprefix("json").strip()
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return None
    return _cause_from_mapping(payload)


def _cause_from_mapping(payload: dict[str, Any]) -> Cause | None:
    cause = scrub(str(payload.get("cause") or ""), limit=240)
    if len(cause) < 8:
        return None
    kind = str(payload.get("kind") or "suspected")
    if kind not in {"concrete", "suspected"}:
        kind = "suspected"
    return Cause(kind, cause)


def prometheus_value(base_url: str, expr: str, *, timeout: float, opener: Callable[..., Any] = urlopen) -> str | None:
    request = Request(f"{base_url.rstrip('/')}/api/v1/query?query={quote(expr)}", method="GET")
    with opener(request, timeout=timeout) as response:
        payload = json.loads(response.read().decode("utf-8"))
    result = payload.get("data", {}).get("result", []) if isinstance(payload, dict) else []
    if not result or not isinstance(result, list):
        return None
    value = result[0].get("value") if isinstance(result[0], dict) else None
    if not isinstance(value, list) or len(value) < 2:
        return None
    return str(value[1])
