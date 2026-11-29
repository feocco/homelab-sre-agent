from __future__ import annotations

import logging
import sys
import threading
import time

from .config import Config
from .docker_logs import DockerLogCollector
from .github import github_client_from_config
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
    service = SREService(
        config=config,
        catalog_loader=lambda: load_catalog(config.service_metadata_path, default_issue_repo=config.default_issue_repo),
        state=state,
        github=github,
        logs=DockerLogCollector(),
        issue_notifier=IssueNotifier() if config.issue_notifications_enabled else None,
        triage_notifier=triage_notifier_from_config(config),
    )
    start_lifecycle_sweeper(config, service)
    SREServer(config=config, service=service).serve_forever()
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


if __name__ == "__main__":
    sys.exit(main())
