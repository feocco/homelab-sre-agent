from __future__ import annotations

import json
import tempfile
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import TestCase
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from homelab_sre_agent.github import GitHubAPIError
from homelab_sre_agent.metadata import CatalogUnavailableError, load_catalog
from homelab_sre_agent.server import SREServer
from homelab_sre_agent.service import SREService
from homelab_sre_agent.state import StateStore

from test_sre_agent import FakeGitHub, FakeLogs, make_config, payload

METADATA = """
services:
  plant-monitor:
    containers: [plant-monitor]
    source:
      repo: feocco/plant-monitor
    sre:
      enabled: true
"""


class ForbiddenLabelsGitHub(FakeGitHub):
    def ensure_label(self, *, repo: str, name: str, color: str, description: str) -> None:
        raise GitHubAPIError(403, '{"message":"Resource not accessible by integration"}')


class InvalidIssueGitHub(FakeGitHub):
    def create_issue(self, *, repo, title, body, labels):
        raise GitHubAPIError(422, '{"message":"Validation Failed"}')


class IntakeResilienceTests(TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)
        self.config = make_config(self.path, dry_run=False)

    def service(self, github: FakeGitHub, *, write_metadata: bool = True) -> SREService:
        if write_metadata:
            (self.path / "services.yaml").write_text(METADATA, encoding="utf-8")
        return SREService(
            config=self.config,
            catalog_loader=lambda: load_catalog(
                self.config.service_metadata_path, default_issue_repo="feocco/homelab-config"
            ),
            state=StateStore(self.config.state_path),
            github=github,
            logs=FakeLogs("ERROR failed"),
        )

    def serve(self, service: SREService) -> str:
        server = SREServer(config=self.config, service=service)
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), server._handler())
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 1)
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        return f"http://127.0.0.1:{httpd.server_address[1]}"

    def post(self, base_url: str) -> tuple[int, dict]:
        request = Request(
            f"{base_url}/v1/incidents",
            data=json.dumps(payload()).encode("utf-8"),
            headers={"Authorization": "Bearer secret", "Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urlopen(request, timeout=5) as response:
                return response.status, json.loads(response.read())
        except HTTPError as exc:
            return exc.code, json.loads(exc.read())

    def test_missing_metadata_is_an_error_not_an_empty_catalog(self) -> None:
        with self.assertRaises(CatalogUnavailableError):
            load_catalog(self.path / "absent.yaml", default_issue_repo="feocco/homelab-config")

    def test_missing_metadata_returns_503_so_the_watcher_retries(self) -> None:
        base_url = self.serve(self.service(FakeGitHub(), write_metadata=False))

        status, body = self.post(base_url)
        self.assertEqual(status, 503)
        self.assertEqual(body["error"], "service metadata unavailable")

        try:
            urlopen(f"{base_url}/health", timeout=5)
            raise AssertionError("health should fail without service metadata")
        except HTTPError as exc:
            self.assertEqual(exc.code, 503)

    def test_label_403_still_files_the_issue_and_returns_200(self) -> None:
        github = ForbiddenLabelsGitHub()
        service = self.service(github)
        base_url = self.serve(service)

        status, body = self.post(base_url)

        self.assertEqual(status, 200)
        self.assertEqual(body["status"], "created")
        self.assertEqual(body["issue"]["repo"], "feocco/plant-monitor")
        self.assertEqual(github.dry_run_actions[-1]["action"], "create_issue")
        self.assertEqual(github.dry_run_actions[-1]["repo"], "feocco/plant-monitor")
        self.assertEqual(github.dry_run_actions[-1]["labels"], [])
        count = service.state.connection.execute("SELECT COUNT(*) FROM incident_observations").fetchone()[0]
        self.assertEqual(count, 1)

    def test_github_422_releases_the_claim_so_the_next_report_retries(self) -> None:
        service = self.service(InvalidIssueGitHub())
        base_url = self.serve(service)

        first_status, first = self.post(base_url)
        second_status, second = self.post(base_url)

        self.assertEqual((first_status, first["status"]), (200, "recorded"))
        self.assertEqual((second_status, second["status"]), (200, "recorded"))
        self.assertEqual(second["github_error"], 422)
