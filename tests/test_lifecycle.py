from __future__ import annotations

import json
import tempfile
import threading
from datetime import timedelta
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import TestCase
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import Request, urlopen

from homelab_sre_agent.config import Config
from homelab_sre_agent.dashboard import render_family_from_state, render_index_from_state
from homelab_sre_agent.lifecycle import LifecycleStore, TransitionError, clean_title
from homelab_sre_agent.metadata import load_catalog
from homelab_sre_agent.server import SREServer
from homelab_sre_agent.service import SREService
from homelab_sre_agent.state import StateStore

from test_sre_agent import FakeClock, FakeGitHub, FakeLogs, make_config, payload

METADATA = """
services:
  plant-monitor:
    containers: [plant-monitor]
    source:
      repo: feocco/plant-monitor
    issue_repo: feocco/plant-monitor
    sre:
      enabled: true
"""


class Harness:
    def __init__(self, worker_token: str | None = "worker-secret") -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name)
        (self.path / "services.yaml").write_text(METADATA, encoding="utf-8")
        base = make_config(self.path, dry_run=False)
        self.config = Config(**{**base.__dict__, "worker_token": worker_token})
        self.clock = FakeClock()
        self.github = FakeGitHub()
        self.handed_off: list[str] = []
        self.service = SREService(
            config=self.config,
            catalog_loader=lambda: load_catalog(
                self.config.service_metadata_path, default_issue_repo="feocco/homelab-config"
            ),
            state=StateStore(self.config.state_path),
            github=self.github,
            logs=FakeLogs("2026-05-09T05:00:00Z ERROR plant sensor read failed"),
            now_func=self.clock.now,
            triage_notifier=lambda item: self.handed_off.append(item.state),
        )

    def incident(self) -> dict:
        return self.service.handle_incident(payload())

    def only(self):
        items = self.service.lifecycle.list()
        assert len(items) == 1, items
        return items[0]


class LifecycleTests(TestCase):
    def setUp(self) -> None:
        self.h = Harness()
        self.addCleanup(self.h.tmp.cleanup)

    def test_first_sighting_is_new_and_handed_to_the_worker(self) -> None:
        result = self.h.incident()
        item = self.h.only()
        self.assertEqual(result["lifecycle"], "new")
        self.assertEqual(item.state, "new")
        self.assertEqual(item.title, "ERROR plant sensor read failed")
        self.assertEqual(self.h.handed_off, ["new"])
        trail = self.h.service.lifecycle.transitions(item.family_type, item.fingerprint)
        self.assertEqual([(t.from_state, t.to_state, t.actor) for t in trail], [(None, "new", "sre-agent")])
        self.assertIn("issue_url", item.links)

    def test_full_path_to_closed_writes_one_transition_each(self) -> None:
        self.h.incident()
        item = self.h.only()
        store = self.h.service.lifecycle
        now = self.h.clock.now()
        store.transition(
            family_type=item.family_type,
            fingerprint=item.fingerprint,
            to_state="triaged",
            decision="actionable",
            actor="incident-worker",
            reason="sensor client retries without backoff",
            model="grok-4.7",
            now=now,
            inputs={"line": "ERROR plant sensor read failed"},
        )
        store.transition(
            family_type=item.family_type,
            fingerprint=item.fingerprint,
            to_state="fixing",
            actor="incident-worker",
            reason="PR opened",
            links={"pr_url": "https://github.com/feocco/plant-monitor/pull/99"},
            now=now,
        )
        store.transition(
            family_type=item.family_type,
            fingerprint=item.fingerprint,
            to_state="verifying",
            actor="incident-worker",
            reason="fix deployed",
            quiet_hours=24,
            now=now,
        )
        self.h.clock.advance(23 * 3600)
        self.assertEqual(self.h.service.sweep_lifecycle(), [])
        self.h.clock.advance(2 * 3600)
        closed = self.h.service.sweep_lifecycle()
        self.assertEqual([c.state for c in closed], ["closed"])
        trail = store.transitions(item.family_type, item.fingerprint)
        self.assertEqual([t.to_state for t in trail], ["new", "triaged", "fixing", "verifying", "closed"])
        self.assertEqual(trail[1].model, "grok-4.7")
        self.assertEqual(trail[-1].outcome, "verified")
        actions = [a["action"] for a in self.h.github.dry_run_actions]
        self.assertIn("close_issue", actions)

    def test_recurrence_after_close_reopens_as_an_eval_case(self) -> None:
        self.h.incident()
        item = self.h.only()
        store = self.h.service.lifecycle
        now = self.h.clock.now()
        store.transition(
            family_type=item.family_type,
            fingerprint=item.fingerprint,
            to_state="closed",
            actor="joe",
            reason="looked fixed",
            now=now,
        )
        self.h.clock.advance(3 * 86400)
        result = self.h.incident()
        self.assertEqual(result["lifecycle"], "reopened")
        last = store.transitions(item.family_type, item.fingerprint)[-1]
        self.assertEqual((last.from_state, last.to_state), ("closed", "reopened"))
        self.assertIn("eval-case", last.outcome or "")
        self.assertEqual(self.h.handed_off, ["new", "reopened"])

    def test_sighting_during_verification_blocks_close_and_reopens(self) -> None:
        self.h.incident()
        item = self.h.only()
        store = self.h.service.lifecycle
        now = self.h.clock.now()
        store.transition(
            family_type=item.family_type,
            fingerprint=item.fingerprint,
            to_state="triaged",
            decision="noise",
            actor="w",
            reason="retry noise",
            now=now,
        )
        store.transition(
            family_type=item.family_type,
            fingerprint=item.fingerprint,
            to_state="verifying",
            actor="w",
            reason="level lowered",
            now=now,
        )
        self.h.clock.advance(3600)
        self.assertEqual(self.h.incident()["lifecycle"], "reopened")

    def test_invalid_transitions_are_rejected(self) -> None:
        self.h.incident()
        item = self.h.only()
        store = self.h.service.lifecycle
        now = self.h.clock.now()
        with self.assertRaises(TransitionError):
            store.transition(
                family_type=item.family_type,
                fingerprint=item.fingerprint,
                to_state="verifying",
                actor="w",
                reason="x",
                now=now,
            )
        with self.assertRaises(TransitionError):
            store.transition(
                family_type=item.family_type,
                fingerprint=item.fingerprint,
                to_state="triaged",
                actor="w",
                reason="no decision",
                now=now,
            )
        with self.assertRaises(TransitionError):
            store.transition(
                family_type=item.family_type,
                fingerprint=item.fingerprint,
                to_state="closed",
                actor="w",
                reason=" ",
                now=now,
            )

    def test_migration_backs_up_and_backfills_existing_families(self) -> None:
        self.h.incident()
        state_path = self.h.config.state_path
        # Simulate a database from before the lifecycle: drop the new tables.
        conn = self.h.service.state.connection
        conn.executescript("DROP TABLE incident_lifecycle; DROP TABLE transitions; DROP TABLE schema_migrations;")
        conn.commit()
        state = StateStore(state_path)
        store = LifecycleStore(state)
        self.assertTrue(state_path.with_name(state_path.name + ".pre-migration-001.bak").exists())
        self.assertEqual(store.backfill(self.h.clock.now()), 1)
        self.assertEqual(store.backfill(self.h.clock.now()), 0)
        item = store.list()[0]
        self.assertEqual(item.state, "new")
        self.assertIn("backfilled", store.transitions(item.family_type, item.fingerprint)[0].reason)

    def test_restart_rederives_titles_stored_before_a_cleaning_rule(self) -> None:
        self.h.incident()
        conn = self.h.service.state.connection
        stale = "homelab-functions dependency: 2026-11-09T16:52:34.911741960Z HomelabFunctionsError: 500"
        conn.execute("UPDATE incident_lifecycle SET title = ?", (stale,))
        conn.commit()
        store = LifecycleStore(StateStore(self.h.config.state_path))
        self.assertEqual(store.list()[0].title, "homelab-functions dependency: HomelabFunctionsError: 500")
        self.assertEqual(store.refresh_titles(), 0)

    def test_clean_title_drops_timestamps_and_pids(self) -> None:
        self.assertEqual(
            clean_title(
                '2026-10-29T13:21:47.083190413Z 2026-10-29 13:21:47.083 UTC [306078] ERROR: column "url" does not exist'
            ),
            'ERROR: column "url" does not exist',
        )


class DashboardTests(TestCase):
    def setUp(self) -> None:
        self.h = Harness()
        self.addCleanup(self.h.tmp.cleanup)
        self.h.incident()

    def test_index_shows_state_title_and_hides_stale_by_default(self) -> None:
        state, store = self.h.service.state, self.h.service.lifecycle
        html = render_index_from_state(state, store, "", now=self.h.clock.now())
        self.assertIn("ERROR plant sensor read failed", html)
        self.assertIn("s-new", html)
        self.assertNotIn("2026-05-09T05:00:00Z ERROR", html)
        later = self.h.clock.now() + timedelta(days=45)
        self.assertIn("Nothing here.", render_index_from_state(state, store, "view=open", now=later))
        self.assertIn("ERROR plant sensor read failed", render_index_from_state(state, store, "view=stale", now=later))

    def test_family_page_shows_the_audit_trail(self) -> None:
        item = self.h.only()
        self.h.service.lifecycle.transition(
            family_type=item.family_type,
            fingerprint=item.fingerprint,
            to_state="triaged",
            decision="noise",
            actor="incident-worker",
            reason="expected during HA restarts",
            now=self.h.clock.now(),
        )
        html = render_family_from_state(
            self.h.service.state,
            self.h.service.lifecycle,
            f"type={item.family_type}&fingerprint={quote(item.fingerprint)}",
            now=self.h.clock.now(),
        )
        assert html is not None
        self.assertIn("Audit trail", html)
        self.assertIn("expected during HA restarts", html)
        self.assertIn("incident-worker", html)


class WorkerApiTests(TestCase):
    def setUp(self) -> None:
        self.h = Harness()
        self.addCleanup(self.h.tmp.cleanup)
        self.h.incident()
        server = SREServer(config=self.h.config, service=self.h.service)
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), server._handler())
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 1)
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        self.base = f"http://127.0.0.1:{httpd.server_address[1]}"

    def call(self, method: str, path: str, body: dict | None = None, token: str = "worker-secret") -> tuple[int, dict]:
        request = Request(
            self.base + path,
            data=json.dumps(body).encode() if body is not None else None,
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
            method=method,
        )
        try:
            with urlopen(request, timeout=5) as response:
                return response.status, json.loads(response.read())
        except HTTPError as exc:
            return exc.code, json.loads(exc.read())

    def test_rejects_a_wrong_token(self) -> None:
        self.assertEqual(self.call("GET", "/v1/worker/incidents", token="nope")[0], 401)

    def test_queue_detail_and_transition(self) -> None:
        status, queue = self.call("GET", "/v1/worker/incidents")
        self.assertEqual(status, 200)
        self.assertEqual(len(queue["incidents"]), 1)
        item = queue["incidents"][0]
        path = f"/v1/worker/incidents/{item['family_type']}/{quote(item['fingerprint'], safe='')}"

        status, detail = self.call("GET", path)
        self.assertEqual(status, 200)
        self.assertEqual(detail["service"]["source_repo"], "feocco/plant-monitor")
        self.assertEqual(detail["transitions"][0]["to_state"], "new")

        status, moved = self.call(
            "POST",
            path + "/transitions",
            {
                "to_state": "triaged",
                "decision": "actionable",
                "actor": "incident-worker",
                "reason": "real bug",
                "model": "grok-4.7",
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(moved["incident"]["state"], "triaged")
        self.assertEqual(self.call("GET", "/v1/worker/incidents")[1]["incidents"], [])

        status, error = self.call("POST", path + "/transitions", {"to_state": "closed", "actor": "w"})
        self.assertEqual(status, 422)
        self.assertIn("reason", error["error"])

    def test_disabled_without_a_token(self) -> None:
        h = Harness(worker_token=None)
        self.addCleanup(h.tmp.cleanup)
        server = SREServer(config=h.config, service=h.service)
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), server._handler())
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        try:
            urlopen(f"http://127.0.0.1:{httpd.server_address[1]}/v1/worker/incidents", timeout=5)
            raise AssertionError("expected 503")
        except HTTPError as exc:
            self.assertEqual(exc.code, 503)
