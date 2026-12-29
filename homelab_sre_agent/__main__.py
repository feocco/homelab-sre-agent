from __future__ import annotations

import json
import logging
import os
import sys
import threading
import time
from urllib.request import Request, urlopen

from .availability import (
    AvailabilityInvestigator,
    ask_model_cause,
    ask_worker_cause,
    claim_ledger,
    prometheus_value,
)
from .config import Config
from .docker_logs import DockerLogCollector
from .github import GitHubAPIError, github_client_from_config
from .metadata import load_catalog
from .notifications import IssueNotifier
from .server import SREServer
from .service import SREService
from .state import StateStore
from .triage import WorkerTriageNotifier


def main() -> int:
    config = Config.from_env()
    logging.basicConfig(
        level=getattr(logging, config.log_level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    state = StateStore(config.state_path)
    github = github_client_from_config(config)
    logs = DockerLogCollector()
    service = SREService(
        config=config,
        catalog_loader=lambda: load_catalog(config.service_metadata_path, default_issue_repo=config.default_issue_repo),
        state=state,
        github=github,
        logs=logs,
        issue_notifier=IssueNotifier() if config.issue_notifications_enabled else None,
        triage_notifier=triage_notifier_from_config(config),
    )
    start_lifecycle_sweeper(config, service)
    SREServer(
        config=config,
        service=service,
        availability=availability_investigator(config, state, github, logs),
    ).serve_forever()
    return 0


def triage_notifier_from_config(config: Config) -> WorkerTriageNotifier | None:
    if not config.incident_worker_url or not config.worker_token:
        logging.getLogger("homelab-sre-agent.triage").info("Incident worker handoff disabled")
        return None
    return WorkerTriageNotifier(
        base_url=config.incident_worker_url,
        token=config.worker_token,
        timeout_seconds=config.http_timeout_seconds,
    )


def start_lifecycle_sweeper(config: Config, service: SREService) -> None:
    logger = logging.getLogger("homelab-sre-agent.lifecycle")
    if config.lifecycle_sweep_seconds <= 0:
        logger.info("Lifecycle sweep disabled")
        return

    def sweep_forever() -> None:
        while True:
            try:
                closed = service.sweep_lifecycle()
                for item in closed:
                    logger.info("Closed %s %s after its quiet window", item.service_name, item.fingerprint[:24])
            except Exception:
                logger.exception("Lifecycle sweep failed")
            time.sleep(config.lifecycle_sweep_seconds)

    threading.Thread(target=sweep_forever, name="sre-lifecycle-sweep", daemon=True).start()
    logger.info("Lifecycle sweep every %s seconds", config.lifecycle_sweep_seconds)


def availability_investigator(
    config: Config,
    state: StateStore,
    github: object,
    logs: DockerLogCollector,
) -> AvailabilityInvestigator:
    from homelab.client import notify_joe

    def phone(*, title: str, message: str, tag: str) -> bool:
        try:
            notify_joe(
                title,
                message,
                tag=tag,
                group="homelab-availability",
                feedback=True,
            )
        except Exception:
            logging.getLogger("homelab-sre-agent.availability").exception("Availability phone notification failed")
            return False
        return True

    def read_commits(repo: str, path: str | None) -> list[dict[str, str]]:
        try:
            return github.list_commits(repo=repo, path=path, limit=3)  # type: ignore[attr-defined]
        except GitHubAPIError:
            return []

    def read_deploys() -> list[dict[str, str]]:
        try:
            return github.list_workflow_runs(  # type: ignore[attr-defined]
                repo="feocco/homelab-config",
                workflow="deploy.yml",
                limit=3,
            )
        except GitHubAPIError:
            return []

    def query(expr: str) -> str | None:
        return prometheus_value(config.prometheus_url, expr, timeout=config.http_timeout_seconds)

    def record_ledger(*, title: str, message: str, tag: str) -> bool:
        """Claim the alert tag in the homelab-functions ledger without pushing to the phone."""
        base = os.environ.get("HOMELAB_FUNCTIONS_URL", "").rstrip("/")
        token = config.functions_token
        if not base or not token:
            return False

        def once() -> bool:
            body = json.dumps(
                {"title": title, "message": message, "tag": tag, "group": "homelab-availability", "record_only": True}
            ).encode("utf-8")
            request = Request(
                f"{base}/v1/notify/joe",
                data=body,
                method="POST",
                headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
            )
            try:
                with urlopen(request, timeout=config.http_timeout_seconds) as response:
                    payload = json.loads(response.read().decode("utf-8"))
            except Exception:
                logging.getLogger("homelab-sre-agent.availability").exception("Ledger-only record failed")
                return False
            return isinstance(payload, dict) and payload.get("status") in {"recorded", "deduped"}

        return claim_ledger(once)

    return AvailabilityInvestigator(
        state=state,
        record_ledger=record_ledger,
        catalog_loader=lambda: load_catalog(config.service_metadata_path, default_issue_repo=config.default_issue_repo),
        inspect_container=logs.inspect_container,
        read_logs=lambda name: logs.collect(container_id=None, container_name=name, tail=40),
        query_prometheus=query,
        read_commits=read_commits,
        read_deploys=read_deploys,
        read_disk=logs.disk_usage,
        ask_worker=lambda evidence: ask_worker_cause(
            evidence,
            base_url=config.incident_worker_url,
            token=config.worker_token,
            timeout=config.http_timeout_seconds,
        ),
        ask_model=lambda evidence: ask_model_cause(evidence, timeout=config.http_timeout_seconds),
        phone=phone,
        local_host=config.local_host,
    )


if __name__ == "__main__":
    sys.exit(main())
