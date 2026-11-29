from __future__ import annotations

import base64
import json
import os
import tempfile
import threading
import time
from datetime import UTC, datetime, timedelta
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import TypeVar, cast
from unittest import TestCase
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from homelab_sre_agent.config import Config
from homelab_sre_agent.docker_logs import DockerLogCollector
from homelab_sre_agent.github import (
    GitHubAppInstallationAuth,
    GitHubClient,
    GitHubIssue,
    IssueResult,
    github_client_from_config,
)
from homelab_sre_agent.metadata import load_catalog
from homelab_sre_agent.notifications import (
    IssueNotifier,
)
from homelab_sre_agent.redact import redact_text
from homelab_sre_agent.server import SREServer
from homelab_sre_agent.service import (
    SRE_LABEL,
    Incident,
    SREService,
    issue_title,
    normalize_for_key,
)
from homelab_sre_agent.state import StateStore

GitHubT = TypeVar("GitHubT", bound=GitHubClient)


class FakeLogs(DockerLogCollector):
    def __init__(self, text: str) -> None:
        self.text = text

    def collect_many(
        self,
        *,
        container_names: tuple[str, ...],
        incident_container_id: str | None,
        incident_container_name: str,
        tail: int,
        since=None,
    ) -> str:
        return self.text


class FakeClock:
    def __init__(self) -> None:
        self.current = datetime(2026, 5, 9, 5, 0, tzinfo=UTC)

    def now(self) -> datetime:
        return self.current

    def advance(self, seconds: int) -> None:
        self.current += timedelta(seconds=seconds)


class FakeGitHub(GitHubClient):
    def __init__(self) -> None:
        super().__init__(token=None, api_url="https://api.github.com", dry_run=True, timeout_seconds=10)
        self.next_issue_number = 2
        self.issues: dict[tuple[str, int], GitHubIssue] = {}
        self.ensured_labels: list[tuple[str, str]] = []

    def create_issue(self, *, repo: str, title: str, body: str, labels: list[str]) -> IssueResult:
        issue = GitHubIssue(
            repo=repo,
            number=self.next_issue_number,
            url=f"https://github.com/{repo}/issues/{self.next_issue_number}",
            title=title,
            labels=tuple(labels),
        )
        self.next_issue_number += 1
        self.issues[(repo, issue.number)] = issue
        self.dry_run_actions.append(
            {"action": "create_issue", "repo": repo, "title": title, "body": body, "labels": labels}
        )
        return IssueResult(repo=repo, number=issue.number, url=issue.url)

    def find_open_issue_by_title(self, *, repo: str, title: str, label: str | None = None) -> IssueResult | None:
        for issue in self.issues.values():
            if issue.repo != repo or issue.title != title:
                continue
            if label is not None and label not in issue.labels:
                continue
            return IssueResult(repo=repo, number=issue.number, url=issue.url)
        return None

    def ensure_label(self, *, repo: str, name: str, color: str, description: str) -> None:
        self.ensured_labels.append((repo, name))


class SlowFakeGitHub(FakeGitHub):
    def create_issue(self, *, repo: str, title: str, body: str, labels: list[str]) -> IssueResult:
        time.sleep(0.05)
        return super().create_issue(repo=repo, title=title, body=body, labels=labels)


class FakeNotifier:
    def __init__(self) -> None:
        self.calls = []

    def notify(self, title: str, message: str, **kwargs):
        self.calls.append((title, message, kwargs))
        return {"status": "sent"}


class FailingNotifier:
    def notify(self, title: str, message: str, **kwargs):
        raise RuntimeError("notification path unavailable")


def make_config(
    path: Path,
    *,
    dry_run: bool = True,
    episode_window_seconds: int = 120,
    issue_comment_cooldown_seconds: int = 3600,
    operational_notification_cooldown_seconds: int = 3600,
    issue_notifications_enabled: bool = False,
) -> Config:
    return Config(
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
        dry_run=dry_run,
        docker_log_tail=200,
        docker_log_lookback_seconds=600,
        episode_window_seconds=episode_window_seconds,
        diagnostic_max_bytes=1_000_000,
        issue_comment_cooldown_seconds=issue_comment_cooldown_seconds,
        operational_notification_cooldown_seconds=operational_notification_cooldown_seconds,
        issue_notifications_enabled=issue_notifications_enabled,
        service_host="127.0.0.1",
        service_port=8094,
        http_timeout_seconds=10,
        log_level="INFO",
    )


def payload(container: str = "plant-monitor", fingerprint: str = "abc123def456") -> dict:
    return {
        "version": 1,
        "source": "homelab-log-watcher",
        "detected_at": "2026-05-09T05:00:00+00:00",
        "incident": {
            "container_id": "container-id",
            "container_name": container,
            "image": "ghcr.io/feocco/plant-monitor:latest",
            "severity": "ERROR",
            "matched_pattern": "ERROR",
            "line": "ERROR token=secret-value failed",
            "normalized_line": "ERROR token=<id> failed",
            "fingerprint": fingerprint,
            "occurred_at": "2026-05-09T05:00:00+00:00",
        },
    }


class ServerTests(TestCase):
    def make_service(self):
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
      autofix: true
""",
            encoding="utf-8",
        )
        config = make_config(path)
        catalog = load_catalog(config.service_metadata_path, default_issue_repo=config.default_issue_repo)
        service = SREService(
            config=config,
            catalog=catalog,
            state=StateStore(config.state_path),
            github=FakeGitHub(),
            logs=FakeLogs("ERROR failed"),
        )
        return tmp, config, service

    def start_server(self, *, catalog_loader=None):
        tmp, config, service = self.make_service()
        if catalog_loader is not None:
            service.catalog = None
            service.catalog_loader = catalog_loader
        server = SREServer(config=config, service=service)
        httpd = server.httpd = ThreadingHTTPServer(
            (config.service_host, 0),
            server._handler(),
        )
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(httpd.shutdown)
        self.addCleanup(httpd.server_close)
        self.addCleanup(thread.join, 1)
        self.addCleanup(tmp.cleanup)
        return f"http://{config.service_host}:{httpd.server_address[1]}"

    def test_docs_route_returns_html_with_endpoint_summary(self) -> None:
        base_url = self.start_server()

        with urlopen(f"{base_url}/docs", timeout=5) as response:
            body = response.read().decode("utf-8")

        self.assertEqual(response.status, 200)
        self.assertIn("text/html", response.headers.get("Content-Type", ""))
        self.assertIn("/openapi.json", body)
        self.assertIn("/v1/incidents", body)
        self.assertIn("Authorization: Bearer", body)
        self.assertIn("/v1/worker/incidents", body)

    def test_openapi_route_returns_openapi_31_json(self) -> None:
        base_url = self.start_server()

        with urlopen(f"{base_url}/openapi.json", timeout=5) as response:
            payload = json.loads(response.read().decode("utf-8"))

        self.assertEqual(response.status, 200)
        self.assertIn("json", response.headers.get("Content-Type", ""))
        self.assertEqual(payload["openapi"], "3.1.0")
        self.assertIn({"bearerAuth": []}, payload["paths"]["/v1/incidents"]["post"]["security"])
        self.assertIn("when SRE_INCIDENT_TOKEN is configured", payload["paths"]["/v1/incidents"]["post"]["description"])
        self.assertIn("422", payload["paths"]["/v1/incidents"]["post"]["responses"])
        self.assertIn("/health", payload["paths"])
        self.assertIn("/incidents", payload["paths"])

    def test_incident_route_returns_422_for_unprocessable_bodies(self) -> None:
        base_url = self.start_server()
        cases = (
            (b'{"incident":', "Expecting value"),
            (b'{"version": 1}', "payload.incident must be an object"),
        )

        for body, expected_error in cases:
            with self.subTest(body=body):
                request = Request(
                    f"{base_url}/v1/incidents",
                    data=body,
                    method="POST",
                    headers={
                        "Authorization": "Bearer secret",
                        "Content-Type": "application/json",
                    },
                )
                with self.assertRaises(HTTPError) as raised:
                    urlopen(request, timeout=5)
                error = json.loads(raised.exception.read().decode("utf-8"))

                self.assertEqual(raised.exception.code, 422)
                self.assertIn(expected_error, error["error"])

    def test_incident_route_hides_internal_value_errors_as_500(self) -> None:
        def failing_catalog_loader():
            raise ValueError("internal catalog failure")

        base_url = self.start_server(catalog_loader=failing_catalog_loader)
        request = Request(
            f"{base_url}/v1/incidents",
            data=json.dumps(payload()).encode("utf-8"),
            method="POST",
            headers={
                "Authorization": "Bearer secret",
                "Content-Type": "application/json",
            },
        )

        with self.assertRaises(HTTPError) as raised:
            urlopen(request, timeout=5)
        error = json.loads(raised.exception.read().decode("utf-8"))

        self.assertEqual(raised.exception.code, 500)
        self.assertEqual(error, {"error": "incident handling failed"})
        self.assertNotIn("internal catalog failure", json.dumps(error))


class MetadataTests(TestCase):
    def test_container_and_image_matching(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "services.yaml"
            path.write_text(
                """
defaults:
  issue_repo: feocco/homelab-config
services:
  plant-monitor:
    containers: [plant-monitor, plant-monitor-temporal]
    images: ["ghcr.io/feocco/plant-monitor:*"]
    source:
      repo: feocco/plant-monitor
    deploy:
      path: plant-monitor
""",
                encoding="utf-8",
            )

            catalog = load_catalog(path, default_issue_repo="feocco/homelab-config")

            by_container = catalog.match(container_name="plant-monitor-temporal", image="unknown")
            by_image = catalog.match(container_name="renamed", image="ghcr.io/feocco/plant-monitor:latest")
            self.assertEqual(by_container.source_repo, "feocco/plant-monitor")
            self.assertEqual(by_image.name, "plant-monitor")
            self.assertFalse(by_container.sre_enabled)


class RedactionTests(TestCase):
    def test_redacts_common_secret_shapes(self) -> None:
        text = "Authorization: Bearer abc.def token=my-token https://user:pass@example.test/path"
        redacted = redact_text(text)

        self.assertNotIn("abc.def", redacted)
        self.assertNotIn("my-token", redacted)
        self.assertNotIn("user:pass", redacted)
        self.assertIn("Authorization=<redacted>", redacted)


class ConfigTests(TestCase):
    def test_config_decodes_github_app_private_key_b64(self) -> None:
        encoded_key = base64.b64encode(b"private-key").decode("ascii")

        with patch.dict(os.environ, {"GITHUB_AUTH_MODE": "app", "GITHUB_APP_PRIVATE_KEY_B64": encoded_key}, clear=True):
            config = Config.from_env()

        self.assertEqual(config.github_auth_mode, "app")
        self.assertEqual(config.github_app_private_key, "private-key")

    def test_github_app_auth_requires_complete_config_when_not_dry_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config = make_config(Path(tmp), dry_run=False)
            config = Config(
                **{
                    **config.__dict__,
                    "github_auth_mode": "app",
                }
            )

            with self.assertRaisesRegex(ValueError, "GITHUB_APP_ID"):
                github_client_from_config(config)


class FakeAppAuth(GitHubAppInstallationAuth):
    def __init__(self) -> None:
        self.now = 1_779_000_000.0
        self.requests: list[str] = []
        super().__init__(
            app_id="123",
            installation_id="456",
            private_key="unused",
            api_url="https://api.github.com",
            timeout_seconds=10,
            now_func=lambda: self.now,
        )

    def _make_jwt(self, now: float) -> str:
        return f"jwt-{int(now)}"

    def _post_installation_token(self, jwt_token: str) -> dict:
        self.requests.append(jwt_token)
        expires = datetime.fromtimestamp(self.now + 3600, UTC).isoformat().replace("+00:00", "Z")
        return {"token": f"token-{len(self.requests)}", "expires_at": expires}


class GitHubAppAuthTests(TestCase):
    def test_installation_token_is_cached_until_near_expiration(self) -> None:
        auth = FakeAppAuth()

        first = auth.token()
        second = auth.token()
        auth.now += 3400
        third = auth.token()

        self.assertEqual(first, "token-1")
        self.assertEqual(second, "token-1")
        self.assertEqual(third, "token-2")
        self.assertEqual(auth.requests, ["jwt-1779000000", "jwt-1779003400"])


class ServiceTests(TestCase):
    def make_service(
        self,
        metadata: str,
        *,
        logs: str = "ERROR token=abc failed",
        episode_window_seconds: int = 120,
        issue_comment_cooldown_seconds: int = 3600,
        operational_notification_cooldown_seconds: int = 3600,
        github: GitHubT | None = None,
        issue_notifier=None,
        issue_notifications_enabled: bool = False,
        now_func=None,
    ) -> tuple[tempfile.TemporaryDirectory[str], SREService, GitHubT]:
        tmp = tempfile.TemporaryDirectory()
        path = Path(tmp.name)
        (path / "services.yaml").write_text(metadata, encoding="utf-8")
        config = make_config(
            path,
            episode_window_seconds=episode_window_seconds,
            issue_comment_cooldown_seconds=issue_comment_cooldown_seconds,
            operational_notification_cooldown_seconds=operational_notification_cooldown_seconds,
            issue_notifications_enabled=issue_notifications_enabled,
        )
        catalog = load_catalog(config.service_metadata_path, default_issue_repo=config.default_issue_repo)
        if github is None:
            github = cast(
                GitHubT,
                GitHubClient(token=None, api_url=config.github_api_url, dry_run=True, timeout_seconds=10),
            )
        service = SREService(
            config=config,
            catalog=catalog,
            state=StateStore(config.state_path),
            github=github,
            logs=FakeLogs(logs),
            issue_notifier=issue_notifier,
            now_func=now_func,
        )
        return tmp, service, github

    def test_metadata_can_reload_between_incidents(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name)
        metadata_path = path / "services.yaml"
        metadata_path.write_text(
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
        config = make_config(path)
        github = GitHubClient(token=None, api_url=config.github_api_url, dry_run=True, timeout_seconds=10)
        service = SREService(
            config=config,
            catalog_loader=lambda: load_catalog(metadata_path, default_issue_repo=config.default_issue_repo),
            state=StateStore(config.state_path),
            github=github,
            logs=FakeLogs("ERROR failed"),
        )

        first = service.handle_incident(payload(fingerprint="first-fingerprint"))
        metadata_path.write_text(
            """
services:
  plant-monitor:
    containers: [plant-monitor]
    source:
      repo: feocco/hello-nas
    sre:
      enabled: true
""",
            encoding="utf-8",
        )
        second = service.handle_incident(payload(fingerprint="second-fingerprint"))

        self.assertEqual(first["issue"]["repo"], "feocco/plant-monitor")
        self.assertEqual(second["issue"]["repo"], "feocco/hello-nas")

    def test_unknown_service_is_ignored_without_issue(self) -> None:
        tmp, service, github = self.make_service("services: {}\n")
        self.addCleanup(tmp.cleanup)

        result = service.handle_incident(payload(container="mystery-service"))

        self.assertEqual(result["status"], "ignored")
        self.assertEqual(result["reason"], "sre disabled")
        self.assertEqual(result["service"], "unknown-mystery-service")
        self.assertEqual(github.dry_run_actions, [])

    def test_service_requires_explicit_sre_enabled(self) -> None:
        tmp, service, github = self.make_service(
            """
services:
  plant-monitor:
    containers: [plant-monitor]
    source:
      repo: feocco/plant-monitor
"""
        )
        self.addCleanup(tmp.cleanup)

        result = service.handle_incident(payload())

        self.assertEqual(result["status"], "ignored")
        self.assertEqual(result["reason"], "sre disabled")
        self.assertEqual(github.dry_run_actions, [])

    def test_repeated_incidents_are_bundled_after_comment_cooldown(self) -> None:
        clock = FakeClock()
        tmp, service, github = self.make_service(
            """
services:
  plant-monitor:
    containers: [plant-monitor]
    source:
      repo: feocco/plant-monitor
    sre:
      enabled: true
""",
            now_func=clock.now,
        )
        self.addCleanup(tmp.cleanup)

        service.handle_incident(payload(fingerprint="fingerprint-one"))
        service.handle_incident(payload(fingerprint="fingerprint-two"))
        service.handle_incident(payload(fingerprint="fingerprint-three"))
        clock.advance(3601)
        service.handle_incident(payload(fingerprint="fingerprint-four"))

        self.assertEqual([action["action"] for action in github.dry_run_actions], ["create_issue", "comment_issue"])
        self.assertIn("Observed 3 more times since the last update.", github.dry_run_actions[-1]["body"])
        self.assertIn("**homelab-sre-agent**", github.dry_run_actions[-1]["body"])

    def test_issue_body_includes_recurrence_history(self) -> None:
        clock = FakeClock()
        tmp, service, github = self.make_service(
            """
services:
  plant-monitor:
    containers: [plant-monitor]
    source:
      repo: feocco/plant-monitor
    sre:
      enabled: true
""",
            now_func=clock.now,
        )
        self.addCleanup(tmp.cleanup)

        service.handle_incident(payload(fingerprint="fingerprint-one"))

        body = github.dry_run_actions[0]["body"]
        self.assertIn("## Recurrence", body)
        self.assertIn("Total observations: `1`", body)
        self.assertIn("Likelihood next 14 days: `unlikely`", body)

    def test_concurrent_same_issue_key_creates_one_issue(self) -> None:
        github = SlowFakeGitHub()
        tmp, service, github = self.make_service(
            """
services:
  plant-monitor:
    containers: [plant-monitor]
    source:
      repo: feocco/plant-monitor
    sre:
      enabled: true
""",
            github=github,
        )
        self.addCleanup(tmp.cleanup)
        results = []
        errors = []

        def handle() -> None:
            try:
                results.append(service.handle_incident(payload()))
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=handle) for _ in range(3)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        self.assertEqual(errors, [])
        self.assertEqual(len(results), 3)
        self.assertEqual([action["action"] for action in github.dry_run_actions].count("create_issue"), 1)

    def test_existing_open_issue_with_same_title_is_reused(self) -> None:
        github = FakeGitHub()
        tmp, service, github = self.make_service(
            """
services:
  plant-monitor:
    containers: [plant-monitor]
    source:
      repo: feocco/plant-monitor
    sre:
      enabled: true
""",
            github=github,
        )
        self.addCleanup(tmp.cleanup)
        incident = Incident.from_payload(payload())
        catalog = service._catalog()
        source = catalog.services[0]
        state_key = service._state_key(
            source,
            incident,
            "ERROR token=abc failed",
            datetime(2026, 5, 9, 5, 0, tzinfo=UTC),
        )
        title = issue_title(source, incident, state_key)
        github.issues[("feocco/plant-monitor", 99)] = GitHubIssue(
            repo="feocco/plant-monitor",
            number=99,
            url="https://github.com/feocco/plant-monitor/issues/99",
            title=title,
            labels=(SRE_LABEL,),
        )

        result = service.handle_incident(payload())

        self.assertEqual(result["status"], "reused")
        self.assertEqual(result["issue"]["number"], 99)
        self.assertNotIn("create_issue", [action["action"] for action in github.dry_run_actions])

    def test_new_issue_sends_phone_notification_with_issue_link(self) -> None:
        github = FakeGitHub()
        fake_notifier = FakeNotifier()
        tmp, service, github = self.make_service(
            """
services:
  plant-monitor:
    containers: [plant-monitor]
    source:
      repo: feocco/plant-monitor
    sre:
      enabled: true
      autofix: true
""",
            github=github,
            issue_notifier=IssueNotifier(fake_notifier.notify),
            issue_notifications_enabled=True,
        )
        self.addCleanup(tmp.cleanup)

        result = service.handle_incident(payload())

        self.assertEqual(result["status"], "created")
        self.assertEqual(len(fake_notifier.calls), 1)
        title, message, kwargs = fake_notifier.calls[0]
        self.assertEqual(title, "SRE issue - plant-monitor")
        self.assertIn("Issue: feocco/plant-monitor#2", message)
        self.assertEqual(kwargs["url"], "https://github.com/feocco/plant-monitor/issues/2")
        buttons = kwargs["buttons"]
        self.assertEqual(buttons[0]["title"], "Open issue")
        self.assertEqual(buttons[0]["action"], "URI")
        self.assertEqual(len(buttons), 1)
        self.assertNotIn("Autofix", message)

    def test_duplicate_issue_update_does_not_resend_phone_notification(self) -> None:
        fake_notifier = FakeNotifier()
        tmp, service, _github = self.make_service(
            """
services:
  plant-monitor:
    containers: [plant-monitor]
    source:
      repo: feocco/plant-monitor
    sre:
      enabled: true
""",
            issue_notifier=IssueNotifier(fake_notifier.notify),
            issue_notifications_enabled=True,
        )
        self.addCleanup(tmp.cleanup)

        service.handle_incident(payload())
        service.handle_incident(payload())

        self.assertEqual(len(fake_notifier.calls), 1)

    def test_homelab_functions_500_routes_to_operational_notification_without_issue(self) -> None:
        fake_notifier = FakeNotifier()
        tmp, service, github = self.make_service(
            """
services:
  homelab-sre-agent:
    containers: [homelab-sre-agent]
    source:
      repo: feocco/homelab-sre-agent
    sre:
      enabled: true
      autofix: true
""",
            logs="ERROR homelab.client.HomelabFunctionsError: 500 Internal Server Error",
            issue_notifier=IssueNotifier(fake_notifier.notify),
            issue_notifications_enabled=True,
        )
        self.addCleanup(tmp.cleanup)

        result = service.handle_incident(payload(container="homelab-sre-agent"))

        self.assertEqual(result["status"], "operational_dependency")
        self.assertEqual(result["route"]["dependency"], "homelab-functions")
        self.assertIsNone(result["issue"])
        self.assertNotIn("create_issue", [action["action"] for action in github.dry_run_actions])
        self.assertEqual(len(fake_notifier.calls), 1)
        title, message, kwargs = fake_notifier.calls[0]
        self.assertEqual(title, "SRE operational - homelab-sre-agent")
        self.assertIn("Dependency: homelab-functions", message)
        self.assertIn("No GitHub issue was created", message)
        self.assertEqual(kwargs["group"], "homelab-sre-operational")
        record = service.state.get_operational_incident(result["route"]["fingerprint"])
        self.assertIsNotNone(record)
        assert record is not None
        self.assertEqual(record.notification_count, 1)
        self.assertEqual(record.total_count, 1)

    def test_operational_repeats_inside_cooldown_do_not_notify_or_create_issue(self) -> None:
        clock = FakeClock()
        fake_notifier = FakeNotifier()
        tmp, service, github = self.make_service(
            """
services:
  homelab-sre-agent:
    containers: [homelab-sre-agent]
    source:
      repo: feocco/homelab-sre-agent
    sre:
      enabled: true
""",
            logs="ERROR homelab.client.HomelabFunctionsError: 500 Internal Server Error",
            issue_notifier=IssueNotifier(fake_notifier.notify),
            issue_notifications_enabled=True,
            now_func=clock.now,
        )
        self.addCleanup(tmp.cleanup)

        first = service.handle_incident(payload(container="homelab-sre-agent", fingerprint="first"))
        clock.advance(120)
        second = service.handle_incident(payload(container="homelab-sre-agent", fingerprint="second"))

        self.assertEqual(first["status"], "operational_dependency")
        self.assertEqual(second["status"], "operational_dependency")
        self.assertFalse(second["notification"]["sent"])
        self.assertEqual(len(fake_notifier.calls), 1)
        self.assertNotIn("create_issue", [action["action"] for action in github.dry_run_actions])
        record = service.state.get_operational_incident(first["route"]["fingerprint"])
        self.assertIsNotNone(record)
        assert record is not None
        self.assertEqual(record.total_count, 2)
        self.assertEqual(record.notification_count, 1)

    def test_operational_notification_failure_does_not_create_issue_or_raise(self) -> None:
        tmp, service, github = self.make_service(
            """
services:
  homelab-sre-agent:
    containers: [homelab-sre-agent]
    source:
      repo: feocco/homelab-sre-agent
    sre:
      enabled: true
""",
            logs="ERROR homelab.client.HomelabFunctionsError: 500 Internal Server Error",
            issue_notifier=IssueNotifier(FailingNotifier().notify),
            issue_notifications_enabled=True,
        )
        self.addCleanup(tmp.cleanup)

        result = service.handle_incident(payload(container="homelab-sre-agent"))

        self.assertEqual(result["status"], "operational_dependency")
        self.assertEqual(result["notification"], {"sent": False, "reason": "send_failed"})
        self.assertEqual(github.dry_run_actions, [])

    def test_operational_repeats_after_cooldown_send_digest_notification(self) -> None:
        clock = FakeClock()
        fake_notifier = FakeNotifier()
        tmp, service, _github = self.make_service(
            """
services:
  homelab-sre-agent:
    containers: [homelab-sre-agent]
    source:
      repo: feocco/homelab-sre-agent
    sre:
      enabled: true
""",
            logs="ERROR homelab.client.HomelabFunctionsError: 500 Internal Server Error",
            operational_notification_cooldown_seconds=300,
            issue_notifier=IssueNotifier(fake_notifier.notify),
            issue_notifications_enabled=True,
            now_func=clock.now,
        )
        self.addCleanup(tmp.cleanup)

        service.handle_incident(payload(container="homelab-sre-agent", fingerprint="first"))
        clock.advance(301)
        result = service.handle_incident(payload(container="homelab-sre-agent", fingerprint="second"))

        self.assertTrue(result["notification"]["sent"])
        self.assertEqual(len(fake_notifier.calls), 2)
        _title, message, _kwargs = fake_notifier.calls[1]
        self.assertIn("Observed: 2 total", message)
        self.assertIn("No GitHub issue was created", message)
        record = service.state.get_operational_incident(result["route"]["fingerprint"])
        self.assertIsNotNone(record)
        assert record is not None
        self.assertEqual(record.notification_count, 2)

    def test_service_metadata_can_route_operational_dependency_by_pattern(self) -> None:
        fake_notifier = FakeNotifier()
        tmp, service, github = self.make_service(
            """
services:
  plant-monitor:
    containers: [plant-monitor]
    source:
      repo: feocco/plant-monitor
    sre:
      enabled: true
      routing:
        operational_dependencies:
          - dependency: home-assistant
            pattern: "Cannot connect to host *.ui.nabu.casa"
            reason: "Home Assistant cloud endpoint is unavailable."
""",
            logs=(
                "ERROR aiohttp.client_exceptions.ClientConnectorError: "
                "Cannot connect to host abc123.ui.nabu.casa:443 ssl:default [None]"
            ),
            issue_notifier=IssueNotifier(fake_notifier.notify),
            issue_notifications_enabled=True,
        )
        self.addCleanup(tmp.cleanup)

        result = service.handle_incident(payload())

        self.assertEqual(result["status"], "operational_dependency")
        self.assertEqual(result["route"]["dependency"], "home-assistant")
        self.assertIn("Home Assistant cloud endpoint is unavailable.", result["route"]["reason"])
        self.assertEqual(github.dry_run_actions, [])
        self.assertEqual(len(fake_notifier.calls), 1)

    def test_issue_body_uses_summary_and_local_diagnostic_reference(self) -> None:
        tmp, service, github = self.make_service(
            """
services:
  plant-monitor:
    containers: [plant-monitor]
    source:
      repo: feocco/plant-monitor
    sre:
      enabled: true
""",
            logs="ERROR HA_LONG_LIVED_TOKEN=super-secret-value failed",
        )
        self.addCleanup(tmp.cleanup)

        service.handle_incident(payload())

        body = github.dry_run_actions[0]["body"]
        self.assertNotIn("super-secret-value", body)
        self.assertIn("Relevant redacted log line:", body)
        self.assertIn("HA_LONG_LIVED_TOKEN=<redacted>", body)
        self.assertIn("Full local diagnostic bundle: `/nas/diagnostics/plant-monitor/", body)
        self.assertIn("SRE state fingerprint:", body)
        self.assertNotIn("## Recent Logs", body)

    def test_traceback_lines_within_episode_update_existing_issue(self) -> None:
        tmp, service, github = self.make_service(
            """
services:
  plant-monitor:
    containers: [plant-monitor]
    source:
      repo: feocco/plant-monitor
    sre:
      enabled: true
""",
            episode_window_seconds=0,
            logs="ERROR request failed\nTraceback\nNameError: name 'CANARY_STATUS' is not defined",
        )
        self.addCleanup(tmp.cleanup)

        traceback_payload = payload(fingerprint="fingerprint-two")
        traceback_payload["incident"]["matched_pattern"] = "Traceback"
        traceback_payload["incident"]["line"] = "Traceback (most recent call last):"
        traceback_payload["incident"]["normalized_line"] = "traceback most recent call last"
        exception_payload = payload(fingerprint="fingerprint-three")
        exception_payload["incident"]["matched_pattern"] = "Exception"
        exception_payload["incident"]["line"] = "NameError: name 'CANARY_STATUS' is not defined"
        exception_payload["incident"]["normalized_line"] = "nameerror name <id> is not defined"

        service.handle_incident(payload(fingerprint="fingerprint-one"))
        service.handle_incident(traceback_payload)
        service.handle_incident(exception_payload)

        self.assertEqual([action["action"] for action in github.dry_run_actions], ["create_issue"])
        body = github.dry_run_actions[0]["body"]
        self.assertIn("hit `NameError`", body)
        self.assertIn("name 'CANARY_STATUS' is not defined", body)

    def test_normalize_for_key_removes_volatile_network_details(self) -> None:
        first = normalize_for_key(
            "2026-05-12T09:55:10.364975952-04:00 aiohttp.client_exceptions.ClientConnectorError: "
            "Cannot connect to host abc123.ui.nabu.casa:443 ssl:default [None]"
        )
        second = normalize_for_key(
            "2026-05-22T02:53:26.526774579-04:00 aiohttp.client_exceptions.ClientConnectorError: "
            "Cannot connect to host xyz789.ui.nabu.casa:443 ssl:default [None]"
        )

        self.assertEqual(first, second)
        self.assertIn("<host>", first)
