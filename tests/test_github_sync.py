from __future__ import annotations

import json
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import TestCase
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from homelab_sre_agent.github import GitHubAPIError, GitHubAppInstallationAuth, GitHubClient, public_github_message
from homelab_sre_agent.metadata import load_catalog
from homelab_sre_agent.server import SREServer
from homelab_sre_agent.service import SREService
from homelab_sre_agent.state import StateStore

from test_sre_agent import FakeLogs, make_config, payload

PIRATE_RADIO_METADATA = """
services:
  pirate-radio:
    containers: [pirate-radio]
    images:
      - ghcr.io/feocco/pirate-radio:*
    source:
      repo: feocco/pirate-radio
    issue_repo: feocco/pirate-radio
    labels: [homelab-sre, pirate-radio]
    sre:
      enabled: true
"""

FORBIDDEN = {"message": "Resource not accessible by integration", "status": "403"}


class InstallationTokens:
    def __init__(self, *, stay_forbidden: bool) -> None:
        self.value = "stale-token"
        self.stay_forbidden = stay_forbidden
        self.invalidations = 0

    def token(self) -> str:
        return self.value

    def invalidate(self) -> None:
        self.invalidations += 1
        if not self.stay_forbidden:
            self.value = "fresh-token"


class GitHubSyncTests(TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)
        (self.path / "services.yaml").write_text(PIRATE_RADIO_METADATA, encoding="utf-8")
        self.config = make_config(self.path, dry_run=False)

    def test_public_github_message_drops_credentials(self) -> None:
        details = json.dumps({"message": "bad credential ghs_exampletokenvalue and Bearer secret-value"})

        message = public_github_message(details)

        self.assertNotIn("ghs_", message)
        self.assertNotIn("secret-value", message)
        self.assertIn("[redacted]", message)

    def test_invalidate_drops_cached_installation_token(self) -> None:
        auth = GitHubAppInstallationAuth(
            app_id="1",
            installation_id="2",
            private_key="not-a-real-key",
            api_url="https://api.github.com",
            timeout_seconds=1,
        )
        auth._token = "cached-installation-token"
        auth._expires_at = 10**12

        self.assertEqual(auth.token(), "cached-installation-token")
        auth.invalidate()

        self.assertIsNone(auth._token)
        self.assertEqual(auth._expires_at, 0.0)

    def test_personal_token_403_is_not_retried(self) -> None:
        requests: list[dict[str, str]] = []
        base_url = self.serve_github(requests, InstallationTokens(stay_forbidden=True))
        client = GitHubClient(
            token="personal-token",
            api_url=base_url,
            dry_run=False,
            timeout_seconds=5,
        )

        with self.assertRaises(GitHubAPIError) as raised:
            client.create_issue(repo="feocco/pirate-radio", title="title", body="body", labels=[])

        self.assertEqual(raised.exception.status, 403)
        self.assertEqual(public_github_message(raised.exception.details), "Resource not accessible by integration")
        self.assertEqual(len(requests), 1)
        self.assertEqual(requests[0]["path"], "/repos/feocco/pirate-radio/issues")

    def test_stale_installation_token_403_files_pirate_radio_issue(self) -> None:
        requests: list[dict[str, str]] = []
        tokens = InstallationTokens(stay_forbidden=False)
        github = self.client(requests, tokens)
        base_url = self.serve_agent(github)

        with self.assertNoLogs("homelab-sre-agent", level="WARNING"):
            status, body = self.post(base_url)

        self.assertEqual(status, 200)
        self.assertEqual(body["status"], "created")
        self.assertEqual(body["service"], "pirate-radio")
        self.assertEqual(body["issue"]["repo"], "feocco/pirate-radio")
        self.assertEqual(body["issue"]["url"], "https://github.com/feocco/pirate-radio/issues/11")
        self.assertEqual(tokens.invalidations, 1)
        self.assertTrue(all(item["path"].startswith("/repos/feocco/pirate-radio/") for item in requests))
        self.assertEqual(requests[0]["authorization"], "Bearer stale-token")
        created = [item for item in requests if item["method"] == "POST" and item["path"].endswith("/issues")]
        self.assertEqual(len(created), 1)
        self.assertEqual(created[0]["authorization"], "Bearer fresh-token")
        self.assertEqual(
            json.loads(created[0]["body"])["labels"],
            ["homelab-sre", "pirate-radio", "warn"],
        )

    def test_persistent_403_names_the_mapped_repository_and_keeps_the_incident(self) -> None:
        requests: list[dict[str, str]] = []
        tokens = InstallationTokens(stay_forbidden=True)
        github = self.client(requests, tokens)
        service = self.service(github)
        base_url = self.serve_agent(github, service)

        with self.assertLogs("homelab-sre-agent", level="WARNING") as captured:
            status, body = self.post(base_url)

        self.assertEqual(status, 200)
        self.assertEqual(body["status"], "recorded")
        self.assertEqual(body["service"], "pirate-radio")
        self.assertIsNone(body["issue"])
        self.assertEqual(body["github_error"], 403)
        self.assertEqual(
            body["github_error_detail"],
            "feocco/pirate-radio: HTTP 403 Resource not accessible by integration; "
            "likely cause: the homelab-sre GitHub App installation cannot write this repository; "
            "add the repository to the installation and enable issues there",
        )
        log = "\n".join(captured.output)
        self.assertIn("fingerprint=102366c8d924", log)
        self.assertIn(
            "GitHub sync failed for feocco/pirate-radio: HTTP 403 Resource not accessible by integration; "
            "likely cause: the homelab-sre GitHub App installation cannot write this repository",
            log,
        )
        self.assertNotIn("GitHub sync failed: HTTP 403", log)
        self.assertEqual(tokens.invalidations, 1)
        self.assertGreaterEqual(len(requests), 2)
        self.assertTrue(all(item["path"].startswith("/repos/feocco/pirate-radio/") for item in requests))
        count = service.state.connection.execute("SELECT COUNT(*) FROM incident_observations").fetchone()[0]
        self.assertEqual(count, 1)

    def client(self, requests: list[dict[str, str]], tokens: InstallationTokens) -> GitHubClient:
        return GitHubClient(
            token=None,
            token_provider=tokens.token,
            invalidate_token=tokens.invalidate,
            api_url=self.serve_github(requests, tokens),
            dry_run=False,
            timeout_seconds=5,
        )

    def service(self, github: GitHubClient) -> SREService:
        return SREService(
            config=self.config,
            catalog_loader=lambda: load_catalog(
                self.config.service_metadata_path, default_issue_repo="feocco/homelab-config"
            ),
            state=StateStore(self.config.state_path),
            github=github,
            logs=FakeLogs("WARN playback stalled"),
        )

    def serve_agent(self, github: GitHubClient, service: SREService | None = None) -> str:
        agent = service or self.service(github)
        server = SREServer(config=self.config, service=agent)
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), server._handler())
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 1)
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        return f"http://127.0.0.1:{httpd.server_address[1]}"

    def post(self, base_url: str) -> tuple[int, dict]:
        incident = payload(container="pirate-radio", fingerprint="102366c8d924abcdef")
        incident["incident"]["image"] = "ghcr.io/feocco/pirate-radio:latest"
        incident["incident"]["severity"] = "WARN"
        incident["incident"]["matched_pattern"] = "WARN"
        incident["incident"]["line"] = "WARN playback stalled"
        incident["incident"]["normalized_line"] = "WARN playback stalled"
        request = Request(
            f"{base_url}/v1/incidents",
            data=json.dumps(incident).encode("utf-8"),
            headers={"Authorization": "Bearer secret", "Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urlopen(request, timeout=5) as response:
                return response.status, json.loads(response.read())
        except HTTPError as exc:
            return exc.code, json.loads(exc.read())

    def serve_github(self, requests: list[dict[str, str]], tokens: InstallationTokens) -> str:
        lock = threading.Lock()

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self._handle()

            def do_POST(self) -> None:
                self._handle()

            def log_message(self, format: str, *args: object) -> None:
                return

            def _handle(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                path = urlsplit(self.path).path
                authorization = self.headers.get("Authorization") or ""
                with lock:
                    requests.append(
                        {
                            "method": self.command,
                            "path": path,
                            "authorization": authorization,
                            "body": raw.decode("utf-8"),
                        }
                    )
                if tokens.stay_forbidden or authorization != "Bearer fresh-token":
                    self._json(403, FORBIDDEN)
                    return
                if self.command == "GET" and "/labels/" in path:
                    self._json(404, {"message": "Not Found"})
                    return
                if self.command == "POST" and path.endswith("/labels"):
                    self._json(201, {"name": "label", "color": "ededed"})
                    return
                if self.command == "GET" and path.endswith("/issues"):
                    self._json(200, [])
                    return
                if self.command == "POST" and path.endswith("/issues"):
                    self._json(201, {"number": 11, "html_url": "https://github.com/feocco/pirate-radio/issues/11"})
                    return
                self._json(500, {"message": f"unexpected {self.command} {path}"})

            def _json(self, code: int, payload: object) -> None:
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 1)
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        return f"http://127.0.0.1:{httpd.server_address[1]}"
