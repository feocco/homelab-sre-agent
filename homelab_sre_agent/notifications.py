from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Any

from .github import IssueResult
from .metadata import ServiceMetadata

LOGGER = logging.getLogger("homelab-sre-agent.notifications")


class IssueNotifier:
    def __init__(self, notify_func: Callable[..., dict[str, Any]] | None = None) -> None:
        if notify_func is None:
            from homelab.client import notify_joe

            self.notify_func = notify_joe
        else:
            self.notify_func = notify_func

    def send_issue_created(
        self,
        *,
        service: ServiceMetadata,
        incident: Any,
        analysis: Any,
        issue: IssueResult,
        sanitized_line: str,
    ) -> dict[str, Any]:
        buttons: list[dict[str, str]] = [
            {
                "title": "Open issue",
                "action": "URI",
                "uri": issue.url,
            }
        ]
        message = "\n".join(
            [
                f"Issue: {service.issue_repo}#{issue.number}",
                f"Severity: {incident.severity}",
                f"Summary: {analysis.summary}",
                f"Log: {truncate(sanitized_line, 500)}",
            ]
        )
        return self.notify_func(
            f"SRE issue - {service.name}",
            message,
            tag=f"homelab-sre-{service.name}-{issue.number}",
            group="homelab-sre",
            url=issue.url,
            buttons=buttons,
        )

    def send_operational_incident(
        self,
        *,
        service: ServiceMetadata,
        dependency: str,
        reason: str,
        line: str,
        total_count: int,
        latest_seen_at: str,
    ) -> dict[str, Any]:
        message = "\n".join(
            [
                f"Service: {service.name}",
                f"Dependency: {dependency}",
                f"Observed: {total_count} total",
                f"Latest seen: {latest_seen_at}",
                f"Reason: {reason}",
                f"Log: {truncate(line, 500)}",
                "No GitHub issue was created because this is classified as operational/downstream.",
            ]
        )
        return self.notify_func(
            f"SRE operational - {service.name}",
            message,
            tag=f"homelab-sre-operational-{service.name}-{dependency}",
            group="homelab-sre-operational",
        )


def truncate(value: str, limit: int) -> str:
    if len(value) <= limit:
        return value
    return f"{value[: limit - 1]}..."
