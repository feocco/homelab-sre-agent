from __future__ import annotations

import json
import os
import tempfile
import threading
import time
from datetime import UTC, datetime, timedelta
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from homelab_sre_agent.availability import (
    AvailabilityInvestigator,
    Cause,
    _episode_quiet,
    _evidence_json,
    ask_model_cause,
    ask_worker_cause,
    availability_tag,
    claim_ledger,
    parse_grafana_webhook,
)
from homelab_sre_agent.config import Config
from homelab_sre_agent.docker_logs import DockerLogCollector
from homelab_sre_agent.github import GitHubClient
from homelab_sre_agent.metadata import ServiceCatalog, ServiceMetadata, load_catalog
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

    def test_same_instant_in_offset_and_utc_share_tag_and_episode_key(self) -> None:
        offset = "2026-12-26T22:49:20-05:00"
        utc = "2026-12-27T03:49:20Z"
        expected = "avail-abc123def456-20261227T034920Z-firing"
        self.assertEqual(availability_tag(FINGERPRINT, offset, "firing"), expected)
        self.assertEqual(availability_tag(FINGERPRINT, utc, "firing"), expected)
        offset_alert = parse_grafana_webhook(
            {
                "status": "firing",
                "alerts": [
                    {
                        "fingerprint": FINGERPRINT,
                        "startsAt": offset,
                        "labels": {"service": "hass-janitor"},
                        "annotations": {},
                    }
                ],
            }
        )[0]
        utc_alert = parse_grafana_webhook(
            {
                "status": "firing",
                "alerts": [
                    {
                        "fingerprint": FINGERPRINT,
                        "startsAt": utc,
                        "labels": {"service": "hass-janitor"},
                        "annotations": {},
                    }
                ],
            }
        )[0]
        self.assertEqual(offset_alert.episode_key, utc_alert.episode_key)
        self.assertEqual(offset_alert.tag("firing"), expected)
        self.assertEqual(utc_alert.tag("firing"), expected)

    def test_unparseable_starts_at_keeps_the_legacy_tag_token(self) -> None:
        self.assertEqual(
            availability_tag(FINGERPRINT, "not-a-time", "firing"),
            "avail-abc123def456-TT-firing",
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
        message = phone.calls[1]["message"]
        self.assertIn("is back. Reason:", message)
        self.assertIn("not on this host", message)
        self.assertIn("It was down", message)
        self.assertNotEqual(message.strip(), "plant-monitor is back.")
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
        with patch.dict(os.environ, {"AVAILABILITY_LLM_API_KEY": "", "XAI_API_KEY": ""}):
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


def grafana_alert(
    rule_uid: str, *, status: str = "firing", alertname: str, service: str | None = None, starts: str = STARTS
) -> dict:
    labels = {"alertname": alertname, "investigate": "availability", "rule_uid": rule_uid}
    if service:
        labels["name"] = service
    return {
        "status": status,
        "alerts": [
            {
                "fingerprint": FINGERPRINT,
                "startsAt": starts,
                "labels": labels,
                "annotations": {"summary": f"{alertname} summary", "description": "Check things."},
            }
        ],
    }


def running(started_at: str, restarts: int = 0) -> dict:
    return {
        "name": "homebox",
        "status": "running",
        "exit_code": 0,
        "oom_killed": False,
        "restart_count": restarts,
        "started_at": started_at,
        "finished_at": None,
    }


def prom(values: dict[str, str]):
    def query(expr: str) -> str | None:
        for needle, value in values.items():
            if needle in expr:
                return value
        return None

    return query


def run_one(payload: dict, **sources) -> RecordingPhone:
    phone = RecordingPhone()
    sources.setdefault("ask_worker", lambda _evidence: None)
    sources.setdefault("ask_model", lambda _evidence: None)
    agent, _state = investigator(phone, **sources)
    agent.handle(payload, background=False)
    agent._tmp.cleanup()  # type: ignore[attr-defined]
    return phone


# Grafana webhook as homelab-sre-agent receives it, trimmed to the fields it reads.
GRAFANA_RESTART = {
    "receiver": "homelab-investigate",
    "status": "firing",
    "alerts": [
        {
            "status": "firing",
            "labels": {
                "alertname": "Important container restarted",
                "grafana_folder": "Homelab",
                "investigate": "availability",
                "name": "homebox",
                "rule_uid": "homelab_container_restart",
                "severity": "critical",
            },
            "annotations": {
                "summary": "An important Docker container restarted.",
                "description": "Check recent logs and deploy history for the affected service.",
            },
            "startsAt": "2026-12-11T01:21:00Z",
            "endsAt": "0001-01-01T00:00:00Z",
            "fingerprint": "9f2c1a7b3d4e5f60",
        }
    ],
    "groupLabels": {"alertname": "Important container restarted"},
    "title": "[FIRING:1] Important container restarted",
}
DEPLOY = {
    "conclusion": "success",
    "date": "2026-12-11T01:13:00Z",
    "url": "https://github.com/feocco/homelab-config/actions/runs/1",
    "sha": "abc1234",
}


class RestartAndDiskTests(TestCase):
    RESTART = grafana_alert("homelab_container_restart", alertname="Important container restarted", service="homebox")

    def test_a_restart_after_a_deploy_names_the_deploy(self) -> None:
        phone = run_one(
            self.RESTART,
            inspect_container=lambda _name: running("2026-12-11T01:12:30Z"),
            read_deploys=lambda: [
                {
                    "conclusion": "success",
                    "date": "2026-12-11T01:05:00Z",
                    "url": "https://github.com/feocco/homelab-config/actions/runs/1",
                    "sha": "abc1234",
                }
            ],
        )
        self.assertEqual(len(phone.calls), 1)
        self.assertEqual(phone.calls[0]["title"], "Homelab: homebox restarted")
        message = phone.calls[0]["message"]
        self.assertIn("homebox restarted.", message)
        self.assertIn("Suspected cause: homebox was recreated 8 min after a deploy run started (success)", message)
        self.assertIn("https://github.com/feocco/homelab-config/actions/runs/1", message)
        self.assertNotIn("investigation unavailable", message)

    def test_a_crash_loop_is_concrete_without_a_deploy(self) -> None:
        phone = run_one(self.RESTART, inspect_container=lambda _name: running("2026-12-11T01:20:00Z", restarts=4))
        self.assertIn("Cause: homebox crashed and Docker restarted it 4 times", phone.calls[0]["message"])

    def test_a_restart_with_no_deploy_and_no_crash_is_suspected(self) -> None:
        phone = run_one(
            self.RESTART,
            inspect_container=lambda _name: running("2026-12-10T12:00:00Z"),
            read_deploys=lambda: [{"conclusion": "success", "date": "2026-12-09T01:05:00Z", "url": "", "sha": ""}],
        )
        self.assertIn("Suspected cause: homebox was recreated", phone.calls[0]["message"])
        self.assertIn("no deploy run near it", phone.calls[0]["message"])

    def test_a_restart_with_unreadable_docker_falls_back_to_the_raw_alert_text(self) -> None:
        phone = run_one(self.RESTART, inspect_container=Boom())
        self.assertIn("investigation unavailable", phone.calls[0]["message"])
        self.assertEqual(phone.calls[0]["title"], "Homelab: homebox restarted")

    def test_restart_resolution_sends_nothing(self) -> None:
        phone = RecordingPhone()
        agent, _state = investigator(phone)
        self.addCleanup(agent._tmp.cleanup)  # type: ignore[attr-defined]
        resolved = grafana_alert("homelab_container_restart", status="resolved", alertname="x", service="homebox")
        result = agent.handle(resolved, background=False)
        self.assertEqual(result["alerts"][0]["status"], "resolve_pending")
        self.assertEqual(phone.calls, [])

    def test_an_unplanned_restart_resolve_names_the_cause(self) -> None:
        phone = RecordingPhone()
        agent, _state = investigator(
            phone,
            inspect_container=lambda _name: running("2026-12-11T01:20:00Z", restarts=4),
            read_deploys=lambda: [],
            ask_worker=lambda _evidence: None,
            ask_model=lambda _evidence: None,
            now_func=lambda: datetime(2026, 12, 11, 1, 28, tzinfo=UTC),
        )
        self.addCleanup(agent._tmp.cleanup)  # type: ignore[attr-defined]
        agent.handle(self.RESTART, background=False)
        agent.handle(
            grafana_alert("homelab_container_restart", status="resolved", alertname="x", service="homebox"),
            background=False,
        )
        self.assertEqual(len(phone.calls), 2)
        message = phone.calls[1]["message"]
        self.assertIn("Reason:", message)
        self.assertIn("crashed", message)
        self.assertNotEqual(message.strip(), "homebox is back.")

    OOM = grafana_alert("homelab_container_oom", alertname="Container OOM killed", service="homebox")

    def test_oom_alert_names_the_oom_in_title_and_cause(self) -> None:
        phone = run_one(self.OOM, inspect_container=lambda _name: running("2026-12-11T01:20:00Z", restarts=2))
        self.assertEqual(phone.calls[0]["title"], "Homelab: homebox OOM-killed")
        message = phone.calls[0]["message"]
        self.assertIn("homebox was OOM-killed.", message)
        self.assertIn("Cause: homebox was OOM-killed and Docker restarted it 2 times", message)

    def test_oom_alert_after_a_deploy_says_oom_alert_and_stays_suspected(self) -> None:
        phone = run_one(
            self.OOM,
            inspect_container=lambda _name: running("2026-12-11T01:12:30Z"),
            read_deploys=lambda: [{"conclusion": "success", "date": "2026-12-11T01:05:00Z", "url": "", "sha": ""}],
        )
        self.assertIn(
            "Suspected cause: OOM alert: homebox was recreated 8 min after a deploy run", phone.calls[0]["message"]
        )

    def test_oom_resolution_sends_nothing(self) -> None:
        phone = RecordingPhone()
        agent, _state = investigator(phone)
        self.addCleanup(agent._tmp.cleanup)  # type: ignore[attr-defined]
        result = agent.handle(
            grafana_alert("homelab_container_oom", status="resolved", alertname="x", service="homebox"),
            background=False,
        )
        self.assertEqual(result["alerts"][0]["status"], "resolve_pending")
        self.assertEqual(phone.calls, [])

    def test_unanswered_episode_is_investigated_again_after_the_repage_window(self) -> None:
        clock = [datetime(2026, 12, 11, 1, 22, tzinfo=UTC)]
        phone = RecordingPhone()
        agent, _state = investigator(
            phone,
            inspect_container=lambda _name: running("2026-12-11T01:12:30Z", restarts=1),
            now_func=lambda: clock[0],
            ask_worker=lambda _evidence: None,
            ask_model=lambda _evidence: None,
        )
        self.addCleanup(agent._tmp.cleanup)  # type: ignore[attr-defined]

        first = agent.handle(self.RESTART, background=False)
        clock[0] += timedelta(hours=1)
        inside = agent.handle(self.RESTART, background=False)
        clock[0] += timedelta(hours=3)
        later = agent.handle(self.RESTART, background=False)

        self.assertEqual(
            [first["alerts"][0]["status"], inside["alerts"][0]["status"], later["alerts"][0]["status"]],
            ["notified", "duplicate", "notified"],
        )
        self.assertEqual(len(phone.calls), 2)
        self.assertEqual(phone.calls[0]["tag"], phone.calls[1]["tag"])

    def test_docker_client_is_built_with_a_ten_second_timeout(self) -> None:
        with patch("homelab_sre_agent.docker_logs.docker.from_env") as from_env:
            DockerLogCollector()
        from_env.assert_called_once_with(timeout=10)

    DISK = grafana_alert("homelab_root_disk_full", alertname="Mac mini root disk high")

    def test_disk_alert_reports_usage_and_what_docker_holds(self) -> None:
        containers: list[str] = []
        phone = run_one(
            self.DISK,
            inspect_container=lambda name: containers.append(name) or {"name": name, "status": "absent"},
            query_prometheus=prom({"offset 1d": "85.2", "/ 1e9": "412.3", "100 * (1 -": "87.4"}),
            read_disk=lambda: {
                "images_gb": 38.0,
                "images_unused_gb": 21.0,
                "volumes_gb": 14.0,
                "build_cache_gb": 9.0,
                "total_gb": 61.0,
            },
        )
        self.assertEqual(containers, [])
        self.assertEqual(phone.calls[0]["title"], "Homelab: Mac mini root disk high")
        message = phone.calls[0]["message"]
        self.assertIn("Mac mini root disk high.", message)
        self.assertIn("Suspected cause: The root disk is 87% full (85% a day ago), 412 GB used.", message)
        self.assertIn("Docker holds 61 GB: images 38 (21 unused), volumes 14, build cache 9", message)
        self.assertIn("351 GB is outside Docker", message)
        self.assertIn("alerting/grafana/homelab_root_disk_full/view", message)

    def quiet_run(
        self,
        *,
        now: str = "2026-12-11T01:22:00+00:00",
        container: dict | None = None,
        deploys: list | None = None,
        probe: str = "1",
        record_ok: bool = True,
        also_resolve: bool = False,
    ):
        phone, ledger = RecordingPhone(), RecordingPhone()
        if not record_ok:
            ledger = RecordingPhone(ok=False)
        agent, _state = investigator(
            phone,
            record_ledger=ledger,
            inspect_container=lambda _name: container or running("2026-12-11T01:20:30Z"),
            read_deploys=lambda: [DEPLOY] if deploys is None else deploys,
            query_prometheus=prom({"probe_success": probe}),
            now_func=lambda: datetime.fromisoformat(now),
        )
        agent.handle(GRAFANA_RESTART, background=False)
        if also_resolve:
            agent.handle({**GRAFANA_RESTART, "status": "resolved"}, background=False)
        agent._tmp.cleanup()  # type: ignore[attr-defined]
        return phone, ledger

    def test_a_healthy_recreate_during_a_recent_deploy_is_one_ledger_row(self) -> None:
        phone, ledger = self.quiet_run(also_resolve=True)
        self.assertEqual(phone.calls, [])
        self.assertEqual(len(ledger.calls), 1)
        self.assertEqual(ledger.calls[0]["title"], "Homelab: homebox restarted")
        self.assertTrue(ledger.calls[0]["tag"].endswith("-firing"))
        self.assertNotIn("is back.", ledger.calls[0]["message"])
        self.assertIn("recreated", ledger.calls[0]["message"])

    def test_a_crash_loop_during_a_deploy_still_pages(self) -> None:
        phone, ledger = self.quiet_run(container=running("2026-12-11T01:20:30Z", restarts=3))
        self.assertEqual(len(phone.calls), 1)
        self.assertEqual(ledger.calls, [])

    def test_one_docker_restart_during_a_deploy_still_pages(self) -> None:
        phone, ledger = self.quiet_run(container=running("2026-12-11T01:20:30Z", restarts=1))
        self.assertEqual(len(phone.calls), 1)
        self.assertEqual(ledger.calls, [])

    def test_an_unhealthy_container_during_a_deploy_still_pages(self) -> None:
        container = {**running("2026-12-11T01:20:30Z"), "health": "unhealthy"}
        phone, ledger = self.quiet_run(container=container)
        self.assertEqual(len(phone.calls), 1)
        self.assertEqual(ledger.calls, [])

    def test_a_probe_sample_during_a_deploy_recreate_is_recorded_and_not_phoned(self) -> None:
        phone, ledger = self.quiet_run(probe="0")
        self.assertEqual(phone.calls, [])
        self.assertEqual(len(ledger.calls), 1)
        self.assertTrue(ledger.calls[0]["tag"].endswith("-firing"))

    def test_a_container_still_starting_during_a_deploy_is_recorded_and_not_phoned(self) -> None:
        container = {**running("2026-12-11T01:20:30Z"), "health": "starting"}
        phone, ledger = self.quiet_run(container=container)
        self.assertEqual(phone.calls, [])
        self.assertEqual(len(ledger.calls), 1)

    def test_a_recreate_long_after_the_deploy_started_still_pages(self) -> None:
        phone, ledger = self.quiet_run(now="2026-12-11T01:40:00+00:00")
        self.assertEqual(len(phone.calls), 1)
        self.assertEqual(ledger.calls, [])

    def test_a_restart_with_no_deploy_still_pages(self) -> None:
        phone, ledger = self.quiet_run(deploys=[])
        self.assertEqual(len(phone.calls), 1)
        self.assertEqual(ledger.calls, [])

    def test_when_the_ledger_record_fails_the_deploy_restart_still_stays_quiet(self) -> None:
        phone, _ledger = self.quiet_run(record_ok=False)
        self.assertEqual(phone.calls, [])

    def test_a_state_error_after_a_planned_restart_does_not_phone(self) -> None:
        phone = RecordingPhone()
        agent, _state = investigator(
            phone,
            record_ledger=RecordingPhone(),
            inspect_container=lambda _name: running("2026-12-11T01:20:30Z"),
            read_deploys=lambda: [DEPLOY],
            query_prometheus=prom({"probe_success": "1"}),
            now_func=lambda: datetime.fromisoformat("2026-12-11T01:22:00+00:00"),
        )
        self.addCleanup(agent._tmp.cleanup)  # type: ignore[attr-defined]
        with patch.object(agent.state, "update_availability_episode", side_effect=OSError("disk full")):
            agent.handle(GRAFANA_RESTART, background=False)
        self.assertEqual(phone.calls, [])

    def test_quiet_marker_survives_the_evidence_cut(self) -> None:
        blob = _evidence_json({"quiet_deploy": True, "last_log": "x" * 9000, "service": "homebox"})
        self.assertLessEqual(len(blob), 8000)
        self.assertTrue(_episode_quiet({"evidence_json": blob[:40]}))

    def test_a_probe_down_alert_during_a_deploy_still_pages(self) -> None:
        phone, ledger = RecordingPhone(), RecordingPhone()
        agent, _state = investigator(
            phone,
            record_ledger=ledger,
            inspect_container=lambda _name: running("2026-12-11T01:20:30Z"),
            read_deploys=lambda: [DEPLOY],
            query_prometheus=prom({"probe_success": "0"}),
            now_func=lambda: datetime.fromisoformat("2026-12-11T01:22:00+00:00"),
            ask_worker=lambda _evidence: None,
            ask_model=lambda _evidence: None,
        )
        self.addCleanup(agent._tmp.cleanup)  # type: ignore[attr-defined]
        agent.handle(
            grafana_alert("homelab_http_probe_down", alertname="Probe down", service="homebox"),
            background=False,
        )
        self.assertEqual(len(phone.calls), 1)
        self.assertEqual(ledger.calls, [])

    def test_a_grafana_restart_uses_that_container_not_a_running_sibling(self) -> None:
        seen: list[str] = []

        def inspect(name: str) -> dict:
            seen.append(name)
            if name == "homelab-monitor-prometheus":
                return {**running("2026-12-08T06:41:00Z"), "name": name}
            return {**running("2026-12-11T01:18:00Z"), "name": name}

        catalog = ServiceCatalog(
            services=(
                ServiceMetadata(
                    name="homelab-monitor",
                    containers=("homelab-monitor-prometheus", "homelab-monitor-grafana"),
                    images=(),
                    source_repo=None,
                    source_path_hint=None,
                    issue_repo="feocco/homelab-config",
                    deploy_repo="feocco/homelab-config",
                    deploy_path="services/homelab-monitor",
                    runbook_url=None,
                ),
            ),
            default_issue_repo="feocco/homelab-config",
        )
        phone, ledger = RecordingPhone(), RecordingPhone()
        agent, _state = investigator(
            phone,
            catalog=catalog,
            record_ledger=ledger,
            inspect_container=inspect,
            read_deploys=lambda: [DEPLOY],
            query_prometheus=prom({"probe_success": "1"}),
            now_func=lambda: datetime.fromisoformat("2026-12-11T01:22:00+00:00"),
            ask_worker=lambda _evidence: None,
            ask_model=lambda _evidence: None,
        )
        self.addCleanup(agent._tmp.cleanup)  # type: ignore[attr-defined]
        agent.handle(
            grafana_alert(
                "homelab_container_restart",
                alertname="Important container restarted",
                service="homelab-monitor-grafana",
            ),
            background=False,
        )
        self.assertEqual(seen, ["homelab-monitor-grafana"])
        self.assertEqual(phone.calls, [])
        self.assertIn("deploy run started", ledger.calls[0]["message"])
        self.assertNotIn("no deploy run near it", ledger.calls[0]["message"])

    def test_claim_ledger_retries_until_the_broker_accepts(self) -> None:
        calls: list[int] = []

        def record() -> bool:
            calls.append(1)
            return len(calls) == 3

        pauses: list[float] = []
        self.assertTrue(claim_ledger(record, attempts=4, pause=pauses.append))
        self.assertEqual(len(calls), 3)
        self.assertEqual(pauses, [2, 2])

    def test_claim_ledger_gives_up_without_raising(self) -> None:
        def record() -> bool:
            raise OSError("connection refused")

        self.assertFalse(claim_ledger(record, attempts=2, pause=lambda _seconds: None))

    def test_disk_alert_reads_prometheus_values_at_their_real_length(self) -> None:
        # Values copied from the live Prometheus: about 17 digits each.
        phone = run_one(
            self.DISK,
            query_prometheus=prom(
                {"offset 1d": "68.4149232802415", "/ 1e9": "169.786580992", "100 * (1 -": "69.27097718767104"}
            ),
            read_disk=lambda: {
                "images_gb": 33.5,
                "images_unused_gb": 18.4,
                "volumes_gb": 1.6,
                "build_cache_gb": 5.7,
                "total_gb": 40.8,
            },
        )
        message = phone.calls[0]["message"]
        self.assertIn("The root disk is 69% full (68% a day ago), 170 GB used.", message)
        self.assertNotIn("investigation unavailable", message)

    def test_disk_alert_without_docker_still_reports_the_percentage(self) -> None:
        phone = run_one(self.DISK, query_prometheus=prom({"offset 1d": "", "100 * (1 -": "88.0"}), read_disk=Boom())
        self.assertIn("The root disk is 88% full. Docker usage could not be read.", phone.calls[0]["message"])

    def test_disk_alert_with_no_readings_falls_back(self) -> None:
        phone = run_one(self.DISK, query_prometheus=Boom(), read_disk=Boom())
        self.assertIn("investigation unavailable", phone.calls[0]["message"])

    def test_disk_resolution_says_cleared(self) -> None:
        phone = RecordingPhone()
        agent, _state = investigator(
            phone, query_prometheus=prom({"100 * (1 -": "88.0"}), ask_worker=lambda _e: None, ask_model=lambda _e: None
        )
        self.addCleanup(agent._tmp.cleanup)  # type: ignore[attr-defined]
        agent.handle(self.DISK, background=False)
        agent.handle(
            grafana_alert("homelab_root_disk_full", status="resolved", alertname="Mac mini root disk high"),
            background=False,
        )
        self.assertEqual(phone.calls[1]["title"], "Homelab: Mac mini root disk high cleared")

    def test_a_repeat_of_the_same_disk_episode_phones_once(self) -> None:
        phone = RecordingPhone()
        agent, _state = investigator(
            phone, query_prometheus=prom({"100 * (1 -": "88.0"}), ask_worker=lambda _e: None, ask_model=lambda _e: None
        )
        self.addCleanup(agent._tmp.cleanup)  # type: ignore[attr-defined]
        agent.handle(self.DISK, background=False)
        again = agent.handle(self.DISK, background=False)
        self.assertEqual(again["alerts"][0]["status"], "duplicate")
        self.assertEqual(len(phone.calls), 1)

    def test_docker_disk_usage_sums_images_volumes_and_cache_without_pruning(self) -> None:
        class FakeDocker:
            def __init__(self) -> None:
                self.calls: list[str] = []

            def df(self) -> dict:
                self.calls.append("df")
                return {
                    "Images": [{"Size": 30_000_000_000, "Containers": 1}, {"Size": 8_000_000_000, "Containers": 0}],
                    "Volumes": [{"UsageData": {"Size": 14_000_000_000}}, {"UsageData": {"Size": -1}}],
                    "BuildCache": [{"Size": 9_000_000_000}],
                }

        docker = FakeDocker()
        usage = DockerLogCollector(docker).disk_usage()
        self.assertEqual(
            usage,
            {"images_gb": 38.0, "images_unused_gb": 8.0, "volumes_gb": 14.0, "build_cache_gb": 9.0, "total_gb": 61.0},
        )
        self.assertEqual(docker.calls, ["df"])


NAS_DOWN_AT = "2026-12-15T13:19:00Z"
NAS_HOST = "nasfeo"
UNREACHABLE_SENTENCE = (
    "host nasfeo is unreachable: all 4 of its probes are failing since "
    "2026-12-15T13:19:00Z; check power and network on the host."
)
NOT_ON_HOST = "container pi-hole is not on this host, so nothing answers its health check."


def host_alert(
    *,
    service: str,
    host: str,
    fingerprint: str,
    starts: str = NAS_DOWN_AT,
    rule_uid: str = "homelab_http_probe_down",
    status: str = "firing",
) -> dict:
    return {
        "receiver": "homelab-investigate",
        "status": status,
        "alerts": [
            {
                "status": status,
                "labels": {
                    "alertname": "HTTP probe down",
                    "grafana_folder": "Homelab",
                    "investigate": "availability",
                    "service": service,
                    "host": host,
                    "rule_uid": rule_uid,
                    "severity": "critical",
                },
                "annotations": {
                    "summary": f"{service} HTTP probe is down",
                    "description": "Check the container, health path, and networking.",
                },
                "startsAt": starts,
                "endsAt": "0001-01-01T00:00:00Z",
                "fingerprint": fingerprint,
            }
        ],
        "groupLabels": {"alertname": "HTTP probe down", "service": service},
        "title": f"[FIRING:1] HTTP probe down {service}",
    }


def nas_services() -> list[tuple[str, str]]:
    return [
        ("pi-hole", "a1b2c3d4e5f60718"),
        ("portainer", "b2c3d4e5f6071829"),
        ("homelab-smoke-signal", "c3d4e5f60718293a"),
        ("synology-dsm", "d4e5f60718293a4b"),
    ]


def nas_down_query(expr: str) -> str | None:
    if expr.startswith("count(probe_success") and 'host="nasfeo"' in expr:
        return "4"
    if expr.startswith("max(probe_success") and 'host="nasfeo"' in expr:
        return "0"
    if "probe_success" in expr and 'host="nasfeo"' in expr:
        return "0"
    return None


def worker_says_not_on_this_host(_evidence: dict) -> Cause:
    return Cause("concrete", NOT_ON_HOST)


class HostUnreachableTests(TestCase):
    def test_one_unreachable_host_phones_once_across_separate_alerts(self) -> None:
        clock = [datetime(2026, 12, 15, 13, 19, tzinfo=UTC)]
        phone, ledger = RecordingPhone(), RecordingPhone()
        inspected: list[str] = []

        def inspect(name: str) -> dict:
            inspected.append(name)
            return {"name": name, "status": "absent"}

        agent, _state = investigator(
            phone,
            record_ledger=ledger,
            inspect_container=inspect,
            query_prometheus=nas_down_query,
            ask_worker=worker_says_not_on_this_host,
            ask_model=lambda _evidence: None,
            now_func=lambda: clock[0],
        )
        self.addCleanup(agent._tmp.cleanup)  # type: ignore[attr-defined]
        payloads = [
            host_alert(service=service, host=NAS_HOST, fingerprint=fingerprint)
            for service, fingerprint in nas_services()
        ]
        for payload in payloads:
            agent.handle(payload, background=False)

        self.assertEqual(inspected, [])
        self.assertEqual(len(phone.calls), 1)
        self.assertEqual(phone.calls[0]["title"], "Homelab: nasfeo unreachable")
        self.assertIn(UNREACHABLE_SENTENCE, phone.calls[0]["message"])
        self.assertNotIn("not on this host", phone.calls[0]["message"])
        self.assertNotIn("is down.", phone.calls[0]["message"])
        host_tag = availability_tag(f"host-{NAS_HOST}", NAS_DOWN_AT, "firing")
        fired = {availability_tag(fingerprint, NAS_DOWN_AT, "firing") for _service, fingerprint in nas_services()}
        self.assertEqual(phone.calls[0]["tag"], host_tag)
        self.assertEqual({call["tag"] for call in ledger.calls}, fired)
        self.assertEqual(len(ledger.calls), 4)
        for call in ledger.calls:
            self.assertNotIn("not on this host", call["message"])

        clock[0] += timedelta(hours=1)
        for payload in payloads:
            agent.handle(payload, background=False)
        self.assertEqual(len(phone.calls), 1)

        clock[0] += timedelta(hours=2, minutes=45)
        for payload in payloads:
            agent.handle(payload, background=False)
        self.assertEqual(len(phone.calls), 2)
        self.assertEqual(phone.calls[1]["title"], "Homelab: nasfeo unreachable")
        self.assertEqual(phone.calls[1]["tag"], phone.calls[0]["tag"])
        self.assertIn(UNREACHABLE_SENTENCE, phone.calls[1]["message"])
        self.assertNotIn("not on this host", phone.calls[1]["message"])

    def test_a_service_on_two_hosts_reports_the_failing_host(self) -> None:
        inspected: list[str] = []

        def inspect(name: str) -> dict:
            inspected.append(name)
            return {
                "name": name,
                "status": "running",
                "exit_code": 0,
                "oom_killed": False,
                "restart_count": 0,
                "started_at": "2026-12-15T12:00:00Z",
                "finished_at": None,
            }

        def query(expr: str) -> str | None:
            if expr.startswith("max(probe_success") and 'host="nasfeo"' in expr:
                return "1"
            if expr.startswith("count(probe_success") and 'host="nasfeo"' in expr:
                return "2"
            if "probe_success" in expr and "homelab-log-watcher" in expr:
                if 'host="nasfeo"' in expr:
                    return "0"
                return "1"
            return None

        phone = run_one(
            host_alert(service="homelab-log-watcher", host=NAS_HOST, fingerprint="e5f60718293a4b5c"),
            inspect_container=inspect,
            query_prometheus=query,
        )
        message = phone.calls[0]["message"]
        self.assertIn("homelab-log-watcher on nasfeo is failing its health probe.", message)
        self.assertNotIn("investigation unavailable", message)
        self.assertNotIn("not on this host", message)
        self.assertNotIn("unreachable", message)
        self.assertEqual(inspected, [])

    def test_a_local_absent_container_still_says_not_on_this_host(self) -> None:
        inspected: list[str] = []

        def inspect(name: str) -> dict:
            inspected.append(name)
            return {"name": name, "status": "absent"}

        phone = run_one(
            host_alert(service="plant-monitor", host="macmini", fingerprint="f60718293a4b5c6d"),
            inspect_container=inspect,
        )
        self.assertIn(
            "container plant-monitor is not on this host, so nothing answers its health check.",
            phone.calls[0]["message"],
        )
        self.assertEqual(inspected, ["plant-monitor"])

    def test_up_targets_name_the_host_and_the_paging_alert_resolves_as_the_host(self) -> None:
        inspected: list[str] = []

        def inspect(name: str) -> dict:
            inspected.append(name)
            return {"name": name, "status": "absent"}

        def query(expr: str) -> str | None:
            if expr.startswith("count(probe_success") and 'host="nasfeo"' in expr:
                return "0"
            if expr.startswith("count(up") and 'host="nasfeo"' in expr:
                return "3"
            if expr.startswith("max(up") and 'host="nasfeo"' in expr:
                return "0"
            if "probe_success" in expr and 'host="nasfeo"' in expr:
                return "0"
            return None

        phone = RecordingPhone()
        agent, _state = investigator(
            phone,
            inspect_container=inspect,
            query_prometheus=query,
            ask_worker=worker_says_not_on_this_host,
            ask_model=lambda _evidence: None,
            now_func=lambda: datetime(2026, 12, 15, 13, 25, tzinfo=UTC),
        )
        self.addCleanup(agent._tmp.cleanup)  # type: ignore[attr-defined]
        payload = host_alert(service="pi-hole", host=NAS_HOST, fingerprint="a1b2c3d4e5f60718")
        agent.handle(payload, background=False)
        agent.handle({**payload, "status": "resolved"}, background=False)

        self.assertEqual(inspected, [])
        self.assertEqual(len(phone.calls), 2)
        self.assertIn(
            "host nasfeo is unreachable: all 3 of its up targets are down since "
            "2026-12-15T13:19:00Z; check power and network on the host.",
            phone.calls[0]["message"],
        )
        self.assertNotIn("not on this host", phone.calls[0]["message"])
        self.assertEqual(phone.calls[1]["message"], "host nasfeo is back.")
        self.assertEqual(phone.calls[1]["title"], "Homelab: nasfeo is back")

    def test_a_sibling_stays_quiet_when_the_ledger_is_missing(self) -> None:
        phone = RecordingPhone()
        agent, _state = investigator(
            phone,
            query_prometheus=nas_down_query,
            ask_worker=worker_says_not_on_this_host,
            ask_model=lambda _evidence: None,
        )
        self.addCleanup(agent._tmp.cleanup)  # type: ignore[attr-defined]
        first = host_alert(service="pi-hole", host=NAS_HOST, fingerprint="a1b2c3d4e5f60718")
        second = host_alert(service="portainer", host=NAS_HOST, fingerprint="b2c3d4e5f6071829")
        agent.handle(first, background=False)
        agent.handle(second, background=False)
        again = agent.handle(second, background=False)

        self.assertEqual(len(phone.calls), 1)
        self.assertEqual(phone.calls[0]["title"], "Homelab: nasfeo unreachable")
        self.assertEqual(again["alerts"][0]["status"], "duplicate")

    def test_a_failed_sibling_ledger_write_does_not_phone(self) -> None:
        phone, ledger = RecordingPhone(), RecordingPhone(ok=False)
        agent, _state = investigator(
            phone,
            record_ledger=ledger,
            query_prometheus=nas_down_query,
            ask_worker=worker_says_not_on_this_host,
            ask_model=lambda _evidence: None,
        )
        self.addCleanup(agent._tmp.cleanup)  # type: ignore[attr-defined]
        agent.handle(host_alert(service="pi-hole", host=NAS_HOST, fingerprint="a1b2c3d4e5f60718"), background=False)
        agent.handle(host_alert(service="portainer", host=NAS_HOST, fingerprint="b2c3d4e5f6071829"), background=False)
        agent.handle(host_alert(service="portainer", host=NAS_HOST, fingerprint="b2c3d4e5f6071829"), background=False)

        self.assertEqual(len(phone.calls), 1)
        self.assertEqual(phone.calls[0]["tag"], availability_tag(f"host-{NAS_HOST}", NAS_DOWN_AT, "firing"))
        service_tags = [call["tag"] for call in ledger.calls]
        self.assertIn(availability_tag("b2c3d4e5f6071829", NAS_DOWN_AT, "firing"), service_tags)
        self.assertNotIn(phone.calls[0]["tag"], service_tags)

    def test_an_invalid_host_label_stays_on_the_local_socket(self) -> None:
        inspected: list[str] = []

        def inspect(name: str) -> dict:
            inspected.append(name)
            return {"name": name, "status": "absent"}

        phone = run_one(
            host_alert(service="plant-monitor", host="nas feo", fingerprint="f60718293a4b5c6d"),
            inspect_container=inspect,
        )
        self.assertIn("not on this host", phone.calls[0]["message"])
        self.assertEqual(inspected, ["plant-monitor"])

    def test_alerts_a_minute_apart_in_one_outage_page_once(self) -> None:
        clock = [datetime(2026, 12, 15, 13, 24, 5, tzinfo=UTC)]
        phone, ledger = RecordingPhone(), RecordingPhone()
        agent, _state = investigator(
            phone,
            record_ledger=ledger,
            query_prometheus=nas_down_query,
            ask_worker=worker_says_not_on_this_host,
            ask_model=lambda _evidence: None,
            now_func=lambda: clock[0],
        )
        self.addCleanup(agent._tmp.cleanup)  # type: ignore[attr-defined]
        agent.handle(
            host_alert(
                service="pi-hole",
                host=NAS_HOST,
                fingerprint="a1b2c3d4e5f60718",
                starts="2026-12-15T13:24:00Z",
            ),
            background=False,
        )
        clock[0] = datetime(2026, 12, 15, 13, 25, 5, tzinfo=UTC)
        agent.handle(
            host_alert(
                service="portainer",
                host=NAS_HOST,
                fingerprint="b2c3d4e5f6071829",
                starts="2026-12-15T13:25:00Z",
            ),
            background=False,
        )

        self.assertEqual(len(phone.calls), 1)
        self.assertEqual(phone.calls[0]["tag"], availability_tag(f"host-{NAS_HOST}", "2026-12-15T13:24:00Z", "firing"))
        self.assertEqual(
            ledger.calls[-1]["tag"],
            availability_tag("b2c3d4e5f6071829", "2026-12-15T13:25:00Z", "firing"),
        )
        self.assertNotIn(phone.calls[0]["tag"], {call["tag"] for call in ledger.calls})

    def test_a_later_outage_of_the_same_host_pages_again(self) -> None:
        clock = [datetime(2026, 12, 15, 13, 20, tzinfo=UTC)]
        phone = RecordingPhone()
        agent, _state = investigator(
            phone,
            query_prometheus=nas_down_query,
            ask_worker=worker_says_not_on_this_host,
            ask_model=lambda _evidence: None,
            now_func=lambda: clock[0],
        )
        self.addCleanup(agent._tmp.cleanup)  # type: ignore[attr-defined]
        agent.handle(host_alert(service="pi-hole", host=NAS_HOST, fingerprint="a1b2c3d4e5f60718"), background=False)
        clock[0] += timedelta(hours=1, minutes=41)
        agent.handle(
            host_alert(
                service="pi-hole",
                host=NAS_HOST,
                fingerprint="a1b2c3d4e5f60718",
                starts="2026-12-15T15:00:00Z",
            ),
            background=False,
        )

        self.assertEqual(len(phone.calls), 2)
        self.assertEqual(phone.calls[0]["tag"], availability_tag(f"host-{NAS_HOST}", NAS_DOWN_AT, "firing"))
        self.assertEqual(
            phone.calls[1]["tag"],
            availability_tag(f"host-{NAS_HOST}", "2026-12-15T15:00:00Z", "firing"),
        )
        self.assertNotEqual(phone.calls[0]["tag"], phone.calls[1]["tag"])

    def test_two_threads_page_one_unreachable_host_once(self) -> None:
        phone = RecordingPhone()
        agent, _state = investigator(
            phone,
            query_prometheus=nas_down_query,
            ask_worker=worker_says_not_on_this_host,
            ask_model=lambda _evidence: None,
        )
        self.addCleanup(agent._tmp.cleanup)  # type: ignore[attr-defined]
        barrier = threading.Barrier(2)

        def run(service: str, fingerprint: str) -> None:
            barrier.wait()
            agent.handle(host_alert(service=service, host=NAS_HOST, fingerprint=fingerprint), background=False)

        threads = [
            threading.Thread(target=run, args=("pi-hole", "a1b2c3d4e5f60718")),
            threading.Thread(target=run, args=("portainer", "b2c3d4e5f6071829")),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        self.assertEqual(len(phone.calls), 1)
        self.assertEqual(phone.calls[0]["tag"], availability_tag(f"host-{NAS_HOST}", NAS_DOWN_AT, "firing"))
        self.assertIn(UNREACHABLE_SENTENCE, phone.calls[0]["message"])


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
