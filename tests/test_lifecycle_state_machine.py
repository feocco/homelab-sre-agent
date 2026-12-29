"""Hypothesis machine over LifecycleStore and StateStore on a temporary SQLite file.

The reconcile_tick rule calls SREService.sweep_lifecycle. A live fix is an active
suppression that matches the family's service and title. The sweep reads that
file after a suppression deploy.

Each example copies a database that StateStore and LifecycleStore already
migrated. Opening that copy does not run the DDL script again.
"""

from __future__ import annotations

import shutil
import tempfile
from datetime import timedelta
from pathlib import Path

from homelab_sre_agent.config import Config
from homelab_sre_agent.lifecycle import (
    ALLOWED,
    CLOSED,
    DEFAULT_QUIET_HOURS,
    FIXING,
    NEW,
    OPEN_STATES,
    REOPENED,
    STATES,
    TRIAGED,
    VERIFYING,
    Lifecycle,
    LifecycleStore,
    Transition,
    TransitionError,
    clean_title,
)
from homelab_sre_agent.metadata import ServiceCatalog
from homelab_sre_agent.service import SREService
from homelab_sre_agent.state import StateStore
from homelab_sre_agent.suppressions import load_suppressions
from hypothesis import HealthCheck, settings
from hypothesis import strategies as st
from hypothesis.stateful import RuleBasedStateMachine, invariant, precondition, rule

from test_sre_agent import FakeClock, FakeGitHub, FakeLogs, make_config

FAMILY_TYPE = "incident"
FINGERPRINT = "episode:plant-monitor:sensor"
SERVICE_NAME = "plant-monitor"
LINE = "ERROR plant sensor read failed"
ACTOR = "incident-worker"

_SCHEMA_DIR: tempfile.TemporaryDirectory[str] | None = None
_SCHEMA_PATH: Path | None = None


class SchemaCopyStore(StateStore):
    def migrate(self) -> None:
        present = self.connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'incidents'"
        ).fetchone()
        if present is None:
            super().migrate()


def schema_template() -> Path:
    global _SCHEMA_DIR, _SCHEMA_PATH
    if _SCHEMA_PATH is None:
        _SCHEMA_DIR = tempfile.TemporaryDirectory()
        path = Path(_SCHEMA_DIR.name) / "schema.sqlite3"
        store = SchemaCopyStore(path)
        LifecycleStore(store).connection.close()
        _SCHEMA_PATH = path
    return _SCHEMA_PATH


def reaches_closed(start: str) -> bool:
    seen: set[str] = set()
    pending = [start]
    while pending:
        state = pending.pop()
        if state == CLOSED:
            return True
        if state in seen:
            continue
        seen.add(state)
        pending.extend(ALLOWED.get(state, ()))
    return False


@settings(
    max_examples=500,
    stateful_step_count=8,
    deadline=None,
    derandomize=True,
    suppress_health_check=[HealthCheck.too_slow],
)
class LifecycleMachine(RuleBasedStateMachine):
    def __init__(self) -> None:
        super().__init__()
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.clock = FakeClock()
        self.accepted = 0
        config = make_config(self.root)
        config.state_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(schema_template(), config.state_path)
        state = SchemaCopyStore(config.state_path)
        self.service = SREService(
            config=config,
            catalog=ServiceCatalog(services=(), default_issue_repo="feocco/homelab-config"),
            state=state,
            github=FakeGitHub(),
            logs=FakeLogs(LINE),
            now_func=self.clock.now,
        )
        self.lifecycle: LifecycleStore = self.service.lifecycle

    def teardown(self) -> None:
        self.service.state.connection.close()
        self.tmp.cleanup()

    def _family(self) -> Lifecycle | None:
        return self.lifecycle.get(FAMILY_TYPE, FINGERPRINT)

    def _rows(self) -> list[Transition]:
        return self.lifecycle.transitions(FAMILY_TYPE, FINGERPRINT)

    def _snapshot(self) -> tuple:
        item = self._family()
        body = None
        if item is not None:
            body = (
                item.state,
                item.decision,
                item.reason,
                item.quiet_hours,
                item.state_changed_at,
                tuple(sorted(item.links.items())),
            )
        trail = tuple((row.id, row.from_state, row.to_state, row.actor, row.reason) for row in self._rows())
        return body, trail

    def _fix_is_live(self, item: Lifecycle) -> bool:
        if not item.title:
            return False
        loaded = load_suppressions(self.service.config.suppressions_path, self.clock.now().date())
        return any(entry.matches(item.service_name, item.title) for entry in loaded)

    def _can(self, to_state: str) -> bool:
        item = self._family()
        return item is not None and to_state in ALLOWED[item.state]

    def _in(self, state: str) -> bool:
        item = self._family()
        return item is not None and item.state == state

    def _live(self) -> bool:
        item = self._family()
        return item is not None and self._fix_is_live(item)

    def _note_rows(self) -> None:
        rows = self._rows()
        added = len(rows) - self.accepted
        assert added in (0, 1), f"a move wrote {added} transition rows"
        if added == 1:
            row = rows[-1]
            if row.from_state is None:
                assert row.to_state == NEW
            else:
                assert row.to_state in ALLOWED[row.from_state]
        self.accepted = len(rows)

    def _transition(
        self, to_state: str, *, reason: str, decision: str | None = None, links: dict | None = None
    ) -> None:
        self.lifecycle.transition(
            family_type=FAMILY_TYPE,
            fingerprint=FINGERPRINT,
            to_state=to_state,
            actor=ACTOR,
            reason=reason,
            decision=decision,
            links=links,
            now=self.clock.now(),
        )

    @rule()
    def sighting(self) -> None:
        self.lifecycle.observe(
            family_type=FAMILY_TYPE,
            fingerprint=FINGERPRINT,
            service_name=SERVICE_NAME,
            title=clean_title(LINE),
            now=self.clock.now(),
            line=LINE,
        )
        self._note_rows()

    @rule(decision=st.sampled_from(("noise", "actionable")))
    @precondition(lambda self: self._can(TRIAGED))
    def triage(self, decision: str) -> None:
        self._transition(TRIAGED, reason="classified from the log line", decision=decision)
        self._note_rows()

    @rule()
    @precondition(lambda self: self._can(FIXING))
    def start_fix(self) -> None:
        self._transition(
            FIXING,
            reason="PR opened",
            links={"pr_url": "https://github.com/feocco/homelab-config/pull/110"},
        )
        self._note_rows()

    @rule()
    @precondition(lambda self: not self._live())
    def fix_or_suppression_goes_live(self) -> None:
        expires = (self.clock.now().date() + timedelta(days=90)).isoformat()
        path = self.root / "suppressions.yaml"
        path.write_text(
            "suppressions:\n"
            "  - id: plant-sensor-noise\n"
            "    service: plant-monitor\n"
            "    match: 'sensor read failed'\n"
            "    reason: Sensor retries on the next poll\n"
            f"    expires: {expires}\n",
            encoding="utf-8",
        )
        self.service.config = Config(**{**self.service.config.__dict__, "suppressions_path": path})
        self._note_rows()

    @rule()
    def reconcile_tick(self) -> None:
        item = self._family()
        owed = item is not None and item.state == FIXING and self._fix_is_live(item)
        self.service.sweep_lifecycle()
        self._note_rows()
        if not owed:
            return
        item = self._family()
        state = None if item is None else item.state
        assert state == VERIFYING, f"family stuck in {state} after a reconcile tick with a live fix"
        last = self._rows()[-1]
        assert (last.from_state, last.to_state) == (FIXING, VERIFYING)

    @rule()
    @precondition(lambda self: self._in(VERIFYING))
    def quiet_hours_pass(self) -> None:
        item = self._family()
        assert item is not None
        hours = item.quiet_hours if item.quiet_hours is not None else DEFAULT_QUIET_HOURS
        self.clock.advance(hours * 3600 + 1)
        self._note_rows()

    @rule()
    @precondition(lambda self: self._can(REOPENED))
    def reopen(self) -> None:
        self._transition(REOPENED, reason="recurred")
        self._note_rows()

    @rule(proposed=st.sampled_from(STATES))
    def illegal_move(self, proposed: str) -> None:
        item = self._family()
        if item is not None and proposed in ALLOWED[item.state]:
            self._note_rows()
            return
        before = self._snapshot()
        try:
            self._transition(proposed, reason="not an allowed move", decision="noise")
        except TransitionError:
            assert self._snapshot() == before
            self._note_rows()
            return
        raise AssertionError(f"illegal move to {proposed} succeeded")

    @invariant()
    def only_allowed_moves_succeed(self) -> None:
        item = self._family()
        rows = self._rows()
        if item is None:
            assert rows == []
            return
        assert rows[-1].to_state == item.state
        previous: str | None = None
        for row in rows:
            if row.from_state is None:
                assert previous is None
                assert row.to_state == NEW
            else:
                assert row.from_state == previous
                assert row.to_state in ALLOWED[row.from_state]
            previous = row.to_state

    @invariant()
    def each_accepted_move_writes_one_row(self) -> None:
        assert len(self._rows()) == self.accepted

    @invariant()
    def no_open_state_is_a_dead_end(self) -> None:
        for state in OPEN_STATES:
            assert ALLOWED[state], state

    @invariant()
    def closed_is_reachable_from_every_open_state(self) -> None:
        for state in OPEN_STATES:
            assert reaches_closed(state), state


TestLifecycleStateMachine = LifecycleMachine.TestCase
