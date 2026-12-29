from __future__ import annotations

from datetime import datetime
from typing import Any

import docker

DOCKER_TIMEOUT_SECONDS = 10


class DockerLogCollector:
    def __init__(self, docker_client: Any | None = None, *, timeout_seconds: int = DOCKER_TIMEOUT_SECONDS) -> None:
        self.docker_client = docker_client or docker.from_env(timeout=timeout_seconds)

    def collect(
        self,
        *,
        container_id: str | None,
        container_name: str | None,
        tail: int,
        since: datetime | None = None,
    ) -> str:
        container = self._get_container(container_id=container_id, container_name=container_name)
        kwargs: dict[str, Any] = {"stdout": True, "stderr": True, "timestamps": True}
        if tail:
            kwargs["tail"] = tail
        if since is not None:
            kwargs["since"] = since
        raw = container.logs(**kwargs)
        if isinstance(raw, bytes):
            return raw.decode("utf-8", errors="replace")
        return str(raw)

    def collect_many(
        self,
        *,
        container_names: tuple[str, ...],
        incident_container_id: str | None,
        incident_container_name: str,
        tail: int,
        since: datetime | None = None,
    ) -> str:
        names = list(dict.fromkeys([*container_names, incident_container_name]))
        parts: list[str] = []
        for name in names:
            container_id = incident_container_id if name == incident_container_name else None
            try:
                logs = self.collect(container_id=container_id, container_name=name, tail=tail, since=since)
            except Exception as exc:
                logs = f"Could not collect Docker logs for {name}: {exc}"
            parts.append(f"===== {name} =====\n{logs.strip() or '<no logs>'}")
        return "\n\n".join(parts)

    def inspect_container(self, name: str) -> dict[str, Any]:
        """Read container state. This never starts, stops, or restarts it."""
        try:
            container = self.docker_client.containers.get(name)
        except Exception as exc:
            if exc.__class__.__name__ == "NotFound" or "404" in str(exc):
                return {"name": name, "status": "absent"}
            return {"name": name, "status": "unavailable"}
        state = container.attrs.get("State") if isinstance(container.attrs, dict) else {}
        if not isinstance(state, dict):
            state = {}
        restart_count = container.attrs.get("RestartCount") if isinstance(container.attrs, dict) else None
        exit_code = state.get("ExitCode")
        return {
            "name": name,
            "status": str(state.get("Status") or "unknown"),
            "exit_code": exit_code if isinstance(exit_code, int) else None,
            "oom_killed": bool(state.get("OOMKilled")),
            "restart_count": restart_count if isinstance(restart_count, int) else None,
            "started_at": _short(state.get("StartedAt")),
            "health": str((state.get("Health") or {}).get("Status") or "")
            if isinstance(state.get("Health"), dict)
            else "",
            "finished_at": _short(state.get("FinishedAt")),
        }

    def disk_usage(self) -> dict[str, Any]:
        """Summarize Docker's disk use in GB. This reads /system/df and never prunes."""
        raw = self.docker_client.df()
        df = raw if isinstance(raw, dict) else {}
        images = [item for item in df.get("Images") or [] if isinstance(item, dict)]
        volumes = [item for item in df.get("Volumes") or [] if isinstance(item, dict)]
        cache = [item for item in df.get("BuildCache") or [] if isinstance(item, dict)]
        images_bytes = sum(_size(item.get("Size")) for item in images)
        unused_bytes = sum(_size(item.get("Size")) for item in images if not item.get("Containers"))
        volume_bytes = sum(_size((item.get("UsageData") or {}).get("Size")) for item in volumes)
        cache_bytes = sum(_size(item.get("Size")) for item in cache)
        return {
            "images_gb": _gb(images_bytes),
            "images_unused_gb": _gb(unused_bytes),
            "volumes_gb": _gb(volume_bytes),
            "build_cache_gb": _gb(cache_bytes),
            "total_gb": _gb(images_bytes + volume_bytes + cache_bytes),
        }

    def _get_container(self, *, container_id: str | None, container_name: str | None) -> Any:
        errors: list[str] = []
        for candidate in (container_id, container_name):
            if not candidate:
                continue
            try:
                return self.docker_client.containers.get(candidate)
            except Exception as exc:
                errors.append(str(exc))
        raise RuntimeError("; ".join(errors) or "container id/name missing")


def _size(value: Any) -> int:
    return value if isinstance(value, int) and value > 0 else 0


def _gb(value: int) -> float:
    return round(value / 1e9, 1)


def _short(value: Any) -> str | None:
    if not isinstance(value, str) or not value or value.startswith("0001-"):
        return None
    return value[:20]
