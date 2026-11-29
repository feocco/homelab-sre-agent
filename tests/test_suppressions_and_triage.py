from __future__ import annotations

import json
import tempfile
import threading
from datetime import date
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import TestCase

from homelab_sre_agent.config import Config
from homelab_sre_agent.lifecycle import LifecycleStore, clean_title
from homelab_sre_agent.state import StateStore
from homelab_sre_agent.suppressions import parse_suppressions
from homelab_sre_agent.triage import WorkerTriageNotifier

from test_lifecycle import Harness
from test_sre_agent import FakeClock, payload

TODAY = date(2026, 5, 9)


def entry(**overrides) -> dict:
    base = {
        "id": "plant-sensor-noise",
        "service": "plant-monitor",
        "match": "sensor read failed",
        "reason": "Sensor retries on the next poll; tracked in feocco/plant-monitor#12",
        "expires": "2026-06-01",
    }
    return {**base, **overrides}


class SuppressionRuleTests(TestCase):
    def test_entry_without_expiry_or_reason_is_rejected(self) -> None:
        for key in ("expires", "reason"):
            item = entry()
            del item[key]
            active, problems = parse_suppressions({"suppressions": [item]}, TODAY)
            self.assertEqual(active, [])
            self.assertIn(f"missing {key}", problems[0])

    def test_expired_and_far_future_entries_are_rejected(self) -> None:
        active, problems = parse_suppressions(
            {"suppressions": [entry(expires="2026-05-08"), entry(id="later", expires="2026-12-31")]}, TODAY
        )
        self.assertEqual(active, [])
        self.assertIn("expired on 2026-05-08", problems[0])
        self.assertIn("more than 90 days", problems[1])

    def test_active_entry_matches_its_service_only(self) -> None:
        active, problems = parse_suppressions({"suppressions": [entry()]}, TODAY)
        self.assertEqual(problems, [])
        self.assertTrue(active[0].matches("plant-monitor", "ERROR sensor read failed"))
        self.assertFalse(active[0].matches("bedtime", "ERROR sensor read failed"))


class SuppressedIncidentTests(TestCase):
    def test_suppressed_incident_creates_no_family_or_issue(self) -> None:
        harness = Harness()
        self.addCleanup(harness.tmp.cleanup)
        path = harness.path / "suppressions.yaml"
        path.write_text(
            "suppressions:\n"
            "  - id: plant-token-noise\n"
            "    service: plant-monitor\n"
            "    match: 'token=.* failed'\n"
            "    reason: Expected while the sensor hub restarts\n"
            "    expires: 2026-06-01\n",
            encoding="utf-8",
        )
        harness.service.config = Config(**{**harness.config.__dict__, "suppressions_path": path})

        result = harness.service.handle_incident(payload())

        self.assertEqual(result["status"], "suppressed")
        self.assertEqual(result["suppression"], {"id": "plant-token-noise", "expires": "2026-06-01"})
        self.assertEqual(harness.service.lifecycle.list(), [])
        self.assertEqual(harness.handed_off, [])

    def test_expired_suppression_lets_the_incident_through(self) -> None:
        harness = Harness()
        self.addCleanup(harness.tmp.cleanup)
        path = harness.path / "suppressions.yaml"
        path.write_text(
            "suppressions:\n"
            "  - id: old\n"
            "    service: plant-monitor\n"
            "    match: failed\n"
            "    reason: old noise\n"
            "    expires: 2026-05-01\n",
            encoding="utf-8",
        )
        harness.service.config = Config(**{**harness.config.__dict__, "suppressions_path": path})

        result = harness.service.handle_incident(payload())

        self.assertEqual(result["status"], "created")
        self.assertEqual(harness.handed_off, ["new"])


class WorkerTriageNotifierTests(TestCase):
    def test_posts_the_family_with_the_worker_token(self) -> None:
        received: list[tuple[str, str | None, dict]] = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                received.append((self.path, self.headers.get("Authorization"), body))
                self.send_response(202)
                self.end_headers()

            def log_message(self, format: str, *args: object) -> None:
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        store = LifecycleStore(StateStore(Path(tmp.name) / "state.sqlite3"))
        lifecycle, _ = store.observe(
            family_type="incident",
            fingerprint="episode:plant-monitor:abc",
            service_name="plant-monitor",
            title="sensor read failed",
            now=FakeClock().now(),
            line="sensor read failed",
        )

        WorkerTriageNotifier(base_url=f"http://127.0.0.1:{server.server_port}/", token="worker-secret")(lifecycle)

        self.assertEqual(
            received,
            [
                (
                    "/v1/channels/incident/triage",
                    "Bearer worker-secret",
                    {"family_type": "incident", "fingerprint": "episode:plant-monitor:abc", "state": "new"},
                )
            ],
        )


class LegacyFamilyTests(TestCase):
    def test_backfilled_family_shows_its_existing_github_issue(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        state = StateStore(Path(tmp.name) / "state.sqlite3")
        now = FakeClock().now()
        state.claim_issue_for_incident(
            fingerprint="episode:bedtime:abc",
            service_name="bedtime",
            issue_repo="feocco/bedtime",
            now=now,
            claim_ttl_seconds=300,
        )
        state.record_observation(
            fingerprint="episode:bedtime:abc",
            service_name="bedtime",
            issue_repo="feocco/bedtime",
            source_fingerprint="abc",
            severity="ERROR",
            observed_at=now,
            representative_line="RuntimeError: Missing configured Home Assistant entities",
            diagnostic_reference="/nas/diagnostics/bedtime/x.log",
        )
        state.set_issue(
            fingerprint="episode:bedtime:abc",
            issue_number=7,
            issue_url="https://github.com/feocco/bedtime/issues/7",
            now=now,
        )

        store = LifecycleStore(state)
        store.backfill(now)
        family = store.get("incident", "episode:bedtime:abc")

        assert family is not None
        self.assertEqual(
            family.links,
            {
                "issue_url": "https://github.com/feocco/bedtime/issues/7",
                "issue_number": 7,
                "issue_repo": "feocco/bedtime",
            },
        )
        self.assertEqual(store.list()[0].links["issue_url"], "https://github.com/feocco/bedtime/issues/7")


class DependencyTitleTests(TestCase):
    def test_dependency_titles_drop_the_timestamp_after_the_prefix(self) -> None:
        self.assertEqual(
            clean_title(
                "homelab-functions dependency: 2026-11-09T16:52:34.911741960Z "
                "homelab.client.HomelabFunctionsError: 500 Internal Server Error"
            ),
            "homelab-functions dependency: homelab.client.HomelabFunctionsError: 500 Internal Server Error",
        )
