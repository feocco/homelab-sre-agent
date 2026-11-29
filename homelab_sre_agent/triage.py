from __future__ import annotations

import json
import logging
import urllib.request

from .lifecycle import Lifecycle

LOGGER = logging.getLogger("homelab-sre-agent.triage")


class WorkerTriageNotifier:
    """Hands a new or reopened family to homelab-incident-worker.

    A failed call is logged and dropped: the worker sweeps the queue every 30
    minutes, so the family is triaged on the next sweep either way.
    """

    def __init__(self, *, base_url: str, token: str, timeout_seconds: float = 10) -> None:
        self.url = f"{base_url.rstrip('/')}/v1/channels/incident/triage"
        self.token = token
        self.timeout_seconds = timeout_seconds

    def __call__(self, lifecycle: Lifecycle) -> None:
        body = json.dumps(
            {"family_type": lifecycle.family_type, "fingerprint": lifecycle.fingerprint, "state": lifecycle.state}
        ).encode("utf-8")
        request = urllib.request.Request(
            self.url,
            data=body,
            method="POST",
            headers={"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"},
        )
        with urllib.request.urlopen(request, timeout=self.timeout_seconds) as response:
            LOGGER.info(
                "Handed %s/%s to the incident worker (HTTP %s)",
                lifecycle.family_type,
                lifecycle.fingerprint[:24],
                response.status,
            )
