from __future__ import annotations

import json
import tempfile
import threading
import time
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import TestCase
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from homelab_sre_agent.availability import (
    AvailabilityInvestigator,
    ask_model_cause,
    ask_worker_cause,
    availability_tag,
)
from homelab_sre_agent.config import Config
from homelab_sre_agent.docker_logs import DockerLogCollector
from homelab_sre_agent.github import GitHubClient
from homelab_sre_agent.metadata import load_catalog
from homelab_sre_agent.server import SREServer
from homelab_sre_agent.service import SREService
from homelab_sre_agent.state import StateStore

FINGERPRINT = "abc123def456"
STARTS = "2026-12-11T01:21:00.000Z"
FIRING_TAG = "avail-abc123def456-20261211T012100Z-firing"


def grafana_payload(*, status: str = "firing", service: str = "plant-monitor") -> dict:
    return {
        "status": status,
        "alerts": [
            {
                "fingerprint": FINGERPRINT,
                "startsAt": STARTS,
                "labels": {
                    "alertname": "homelab_http_probe_down",
                    "service": service,
                    "investigate": "availability",
                    "rule_uid": "homelab_http_probe_down",
                },
                "annotations": {
                    "summary": f"{service} HTTP probe is down",
                    "description": "Check the container, health path, and networking.",
                },
            }
        ],
    }


class RecordingPhone:
    def __init__(self, *, ok: bool = True) -> None:
        self.ok = ok
        self.calls: list[dict[str, str]] = []

    def __call__(self, *, title: str, message: str, tag: str) -> bool:
        self.calls.append({"title": title, "message": message, "tag": tag})
        return self.ok


class Boom:
    def __call__(self, *_args, **_kwargs):
        raise RuntimeError("source down")


class ReadOnlyContainer:
    def __init__(self) -> None:
        self.calls: list[str] = []
        self.attrs = {
            "State": {
                "Status": "exited",
                "ExitCode": 137,
                "OOMKilled": True,
                "StartedAt": "2026-12-11T01:00:00Z",
                "FinishedAt": "2026-12-11T01:20:00Z",
            },
            "RestartCount": 3,
        }

    def logs(self, **_kwargs) -> bytes:
        self.calls.append("logs")
        return b"bind 10.1.2.3:8088 failed for ops@example.com token=secret-value\n"

    def restart(self) -> None:
        self.calls.append("restart")

    def start(self) -> None:
        self.calls.append("start")

    def stop(self) -> None:
        self.calls.append("stop")


class ReadOnlyDocker:
    def __init__(self, container: ReadOnlyContainer) -> None:
        self.container = container
        self.calls: list[str] = []
        self.containers = self

    def get(self, name: str) -> ReadOnlyContainer:
        self.calls.append(f"get:{name}")
        return self.container


def investigator(phone: RecordingPhone, **kwargs) -> tuple[AvailabilityInvestigator, StateStore]:
    tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
    state = StateStore(Path(tmp.name) / "state.sqlite3")
    built = AvailabilityInvestigator(state=state, phone=phone, **kwargs)
    built._tmp = tmp  # type: ignore[attr-defined]
    return built, state


class AvailabilityTests(TestCase):
    def test_tag_matches_the_functions_ledger(self) -> None:
        self.assertEqual(availability_tag(FINGERPRINT, STARTS, "firing"), FIRING_TAG)
        self.assertEqual(
            availability_tag(FINGERPRINT, STARTS, "resolved"),
            "avail-abc123def456-20261211T012100Z-resolved",
        )

    def test_every_source_failing_sends_one_unavailable_notification(self) -> None:
        phone = RecordingPhone()
        agent, _state = investigator(
            phone,
            inspect_container=Boom(),
            read_logs=Boom(),
            query_prometheus=Boom(),
            read_commits=Boom(),
            read_deploys=Boom(),
            ask_worker=lambda _evidence: None,
            ask_model=lambda _evidence: None,
        )
        self.addCleanup(agent._tmp.cleanup)  # type: ignore[attr-defined]

        first = agent.handle(grafana_payload(), background=False)
        second = agent.handle(grafana_payload(), background=False)

        self.assertEqual(first["alerts"][0]["status"], "notified")
        self.assertEqual(second["alerts"][0]["status"], "duplicate")
        self.assertEqual(len(phone.calls), 1)
        self.assertIn("investigation unavailable", phone.calls[0]["message"])
        self.assertEqual(phone.calls[0]["tag"], FIRING_TAG)
        self.assertNotIn("10.", phone.calls[0]["message"])

    def test_container_fact_is_the_cause_when_the_worker_is_down(self) -> None:
        phone = RecordingPhone()
        container = ReadOnlyContainer()
        docker = ReadOnlyDocker(container)
        logs = DockerLogCollector(docker)
        agent, _state = investigator(
            phone,
            inspect_container=logs.inspect_container,
            read_logs=lambda name: logs.collect(container_id=None, container_name=name, tail=20),
            query_prometheus=lambda _expr: "502",
            read_commits=Boom(),
            read_deploys=Boom(),
            ask_worker=Boom(),
            ask_model=lambda _evidence: None,
        )
        self.addCleanup(agent._tmp.cleanup)  # type: ignore[attr-defined]

        agent.handle(grafana_payload(), background=False)
        agent.handle(grafana_payload(), background=False)

        self.assertEqual(len(phone.calls), 1)
        message = phone.calls[0]["message"]
        self.assertIn("Cause: container plant-monitor was OOM-killed (exit 137, 3 restarts).", message)
        self.assertNotIn("investigation unavailable", message)
        self.assertNotIn("10.1.2.3", message)
        self.assertNotIn("ops@example.com", message)
        self.assertNotIn("secret-value", message)
        self.assertIn("<redacted>", message)
        self.assertIn("https://grafana.home.feocco.com/alerting/grafana/homelab_http_probe_down/view", message)
        self.assertNotIn("restart", docker.calls)
        self.assertFalse(any(call in {"restart", "start", "stop"} for call in container.calls))

    def test_failed_phone_can_be_retried_for_the_same_episode(self) -> None:
        phone = RecordingPhone(ok=False)
        agent, _state = investigator(phone, ask_worker=lambda _evidence: None, ask_model=lambda _evidence: None)
        self.addCleanup(agent._tmp.cleanup)  # type: ignore[attr-defined]

        agent.handle(grafana_payload(), background=False)
        phone.ok = True
        agent.handle(grafana_payload(), background=False)

        self.assertEqual(len(phone.calls), 2)
        self.assertEqual(phone.calls[1]["tag"], FIRING_TAG)

    def test_resolve_waits_for_the_firing_notification_and_sends_once(self) -> None:
        phone = RecordingPhone()
        agent, _state = investigator(
            phone,
            inspect_container=lambda name: {"name": name, "status": "absent"},
            ask_worker=lambda _evidence: None,
            ask_model=lambda _evidence: None,
        )
        self.addCleanup(agent._tmp.cleanup)  # type: ignore[attr-defined]

        early = agent.handle(grafana_payload(status="resolved"), background=False)
        self.assertEqual(early["alerts"][0]["status"], "resolve_pending")
        self.assertEqual(phone.calls, [])

        agent.handle(grafana_payload(), background=False)
        again = agent.handle(grafana_payload(status="resolved"), background=False)

        self.assertEqual([call["tag"] for call in phone.calls], [FIRING_TAG, FIRING_TAG.replace("firing", "resolved")])
        self.assertIn("is back.", phone.calls[1]["message"])
        self.assertEqual(again["alerts"][0]["status"], "duplicate")

    def test_background_accept_still_phones_once(self) -> None:
        phone = RecordingPhone()
        done = threading.Event()

        def wait_phone(*, title: str, message: str, tag: str) -> bool:
            phone(title=title, message=message, tag=tag)
            done.set()
            return True

        agent, _state = investigator(phone, ask_worker=lambda _evidence: None, ask_model=lambda _evidence: None)
        agent.phone = wait_phone
        self.addCleanup(agent._tmp.cleanup)  # type: ignore[attr-defined]

        accepted = agent.handle(grafana_payload(), background=True)
        self.assertEqual(accepted["alerts"][0]["status"], "accepted")
        self.assertTrue(done.wait(2))
        self.assertEqual(len(phone.calls), 1)

    def test_worker_404_and_missing_model_key_do_not_call_the_network(self) -> None:
        def opener(*_args, **_kwargs):
            raise AssertionError("network")

        self.assertIsNone(
            ask_worker_cause(
                {"service": "plant-monitor"},
                base_url="http://worker.internal",
                token="token",
                timeout=1,
                opener=lambda *_args, **_kwargs: (_ for _ in ()).throw(URLError("down")),
            )
        )
        self.assertIsNone(ask_model_cause({"service": "plant-monitor"}, timeout=1, opener=opener))

    def test_route_accepts_the_functions_token_and_rejects_a_wrong_one(self) -> None:
        phone = RecordingPhone()
        agent, _state = investigator(phone, ask_worker=lambda _evidence: None, ask_model=lambda _evidence: None)
        self.addCleanup(agent._tmp.cleanup)  # type: ignore[attr-defined]
        tmp, config, service = make_service()
        self.addCleanup(tmp.cleanup)
        config = replace_functions_token(config, "functions-token")
        server = SREServer(config=config, service=service, availability=agent)
        httpd = ThreadingHTTPServer((config.service_host, 0), server._handler(agent))
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(httpd.shutdown)
        self.addCleanup(httpd.server_close)
        self.addCleanup(thread.join, 1)
        base = f"http://{config.service_host}:{httpd.server_address[1]}"

        denied = Request(
            f"{base}/v1/alerts/availability",
            data=json.dumps(grafana_payload()).encode(),
            method="POST",
            headers={"Authorization": "Bearer wrong", "Content-Type": "application/json"},
        )
        with self.assertRaises(HTTPError) as caught:
            urlopen(denied, timeout=5)
        self.assertEqual(caught.exception.code, 401)

        accepted = Request(
            f"{base}/v1/alerts/availability",
            data=json.dumps(grafana_payload()).encode(),
            method="POST",
            headers={"Authorization": "Bearer functions-token", "Content-Type": "application/json"},
        )
        with urlopen(accepted, timeout=5) as response:
            body = json.loads(response.read().decode())
        self.assertEqual(response.status, 202)
        self.assertEqual(body["alerts"][0]["status"], "accepted")
        for _ in range(50):
            if phone.calls:
                break
            time.sleep(0.05)
        self.assertEqual(phone.calls[0]["tag"], FIRING_TAG)
        time.sleep(0.1)


def make_service():
    tmp = tempfile.TemporaryDirectory()
    path = Path(tmp.name)
    (path / "services.yaml").write_text(
        """
services:
  plant-monitor:
    containers: [plant-monitor]
    source:
      repo: feocco/plant-monitor
    sre:
      enabled: true
""",
        encoding="utf-8",
    )
    config = Config(
        state_path=path / "state.sqlite3",
        service_metadata_path=path / "services.yaml",
        diagnostic_dir=path / "diagnostics",
        diagnostic_reference_root="/nas/diagnostics",
        incident_token="secret",
        github_token=None,
        github_auth_mode="token",
        github_app_id=None,
        github_app_installation_id=None,
        github_app_private_key=None,
        github_api_url="https://api.github.com",
        default_issue_repo="feocco/homelab-config",
        dry_run=True,
        docker_log_tail=200,
        docker_log_lookback_seconds=600,
        episode_window_seconds=120,
        diagnostic_max_bytes=1_000_000,
        issue_comment_cooldown_seconds=3600,
        operational_notification_cooldown_seconds=3600,
        issue_notifications_enabled=False,
        service_host="127.0.0.1",
        service_port=8094,
        http_timeout_seconds=10,
        log_level="INFO",
    )
    catalog = load_catalog(config.service_metadata_path, default_issue_repo=config.default_issue_repo)
    github = GitHubClient(token=None, api_url="https://api.github.com", dry_run=True, timeout_seconds=10)
    service = SREService(
        config=config,
        catalog=catalog,
        state=StateStore(config.state_path),
        github=github,
        logs=DockerLogCollector(object()),
    )
    return tmp, config, service


def replace_functions_token(config, token: str):
    from dataclasses import replace

    return replace(config, functions_token=token)
