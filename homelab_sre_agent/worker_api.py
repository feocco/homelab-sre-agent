"""JSON API the triage worker uses to read incidents and record its decisions."""

from __future__ import annotations

from dataclasses import asdict
from pathlib import Path
from typing import Any

from .lifecycle import FAMILY_TYPES, NEEDS_TRIAGE, STATES, Lifecycle, TransitionError
from .redact import redact_text
from .service import SREService

MAX_DIAGNOSTIC_CHARS = 16_000


class NotFound(LookupError):
    pass


def list_incidents(service: SREService, *, states: str | None, limit: int) -> dict[str, Any]:
    wanted: tuple[str, ...] | None
    if not states or states == "queue":
        wanted = NEEDS_TRIAGE
    elif states == "all":
        wanted = None
    else:
        wanted = tuple(item for item in states.split(",") if item in STATES)
        if not wanted:
            raise ValueError(f"state must be queue, all, or a comma list of: {', '.join(STATES)}")
    families = {
        (item.family_type, item.fingerprint): item
        for item in service.state.list_dashboard_families(family_type="all", limit=5000)
    }
    rows = []
    for item in service.lifecycle.list(states=wanted, limit=limit):
        summary = families.get((item.family_type, item.fingerprint))
        rows.append(
            {
                **lifecycle_json(item),
                "count": summary.count if summary else None,
                "first_seen_at": summary.first_seen_at if summary else None,
                "last_seen_at": summary.last_seen_at if summary else None,
            }
        )
    return {"ok": True, "incidents": rows}


def incident_detail(service: SREService, family_type: str, fingerprint: str) -> dict[str, Any]:
    lifecycle = _lifecycle(service, family_type, fingerprint)
    detail = service.state.get_dashboard_family(family_type=family_type, fingerprint=fingerprint)
    metadata = None
    try:
        catalog = service._catalog()
        match = next((item for item in catalog.services if item.name == lifecycle.service_name), None)
        if match is not None:
            metadata = {
                "name": match.name,
                "source_repo": match.source_repo,
                "issue_repo": match.issue_repo,
                "deploy_repo": match.deploy_repo,
                "deploy_path": match.deploy_path,
                "runbook_url": match.runbook_url,
                "containers": list(match.containers),
            }
    except Exception:
        metadata = None
    observations = []
    diagnostic = None
    if detail is not None:
        observations = [asdict(item) for item in detail.observations[:10]]
        reference = detail.summary.latest_diagnostic_reference
        if reference:
            diagnostic = read_diagnostic(service, reference)
    return {
        "ok": True,
        "incident": lifecycle_json(lifecycle),
        "summary": asdict(detail.summary) if detail is not None else None,
        "observations": observations,
        "diagnostic_excerpt": diagnostic,
        "service": metadata,
        "transitions": [item.as_dict() for item in service.lifecycle.transitions(family_type, fingerprint)],
    }


def record_transition(service: SREService, family_type: str, fingerprint: str, body: dict[str, Any]) -> dict[str, Any]:
    _lifecycle(service, family_type, fingerprint)
    quiet_hours = body.get("quiet_hours")
    if quiet_hours is not None and (not isinstance(quiet_hours, int) or quiet_hours < 1 or quiet_hours > 24 * 30):
        raise TransitionError("quiet_hours must be an integer from 1 to 720")
    for key, kind in (("inputs", dict), ("actions", list), ("links", dict)):
        if key in body and not isinstance(body[key], kind):
            raise TransitionError(f"{key} must be a JSON {kind.__name__}")
    updated = service.lifecycle.transition(
        family_type=family_type,
        fingerprint=fingerprint,
        to_state=str(body.get("to_state") or ""),
        actor=str(body.get("actor") or ""),
        reason=str(body.get("reason") or ""),
        decision=body.get("decision"),
        inputs=body.get("inputs"),
        actions=body.get("actions"),
        links=body.get("links"),
        outcome=body.get("outcome"),
        model=body.get("model"),
        prompt_version=body.get("prompt_version"),
        quiet_hours=quiet_hours,
        now=service.now_func(),
    )
    return {"ok": True, "incident": lifecycle_json(updated)}


def read_diagnostic(service: SREService, reference: str) -> str | None:
    root = service.config.diagnostic_reference_root.rstrip("/")
    if not reference.startswith(root + "/"):
        return None
    relative = reference[len(root) + 1 :]
    base = Path(service.config.diagnostic_dir).resolve()
    path = (base / relative).resolve()
    if base not in path.parents or not path.is_file():
        return None
    text = path.read_text(encoding="utf-8", errors="replace")
    return redact_text(text[-MAX_DIAGNOSTIC_CHARS:])


def lifecycle_json(item: Lifecycle) -> dict[str, Any]:
    return {
        "family_type": item.family_type,
        "fingerprint": item.fingerprint,
        "service": item.service_name,
        "state": item.state,
        "title": item.title,
        "decision": item.decision,
        "reason": item.reason,
        "state_changed_at": item.state_changed_at,
        "quiet_hours": item.quiet_hours,
        "links": item.links,
    }


def _lifecycle(service: SREService, family_type: str, fingerprint: str) -> Lifecycle:
    if family_type not in FAMILY_TYPES:
        raise NotFound("unknown family type")
    item = service.lifecycle.get(family_type, fingerprint)
    if item is None:
        raise NotFound("incident family not found")
    return item
