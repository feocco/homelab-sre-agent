"""Read-only triage view over the incident lifecycle.

`/incidents` is one list: state, service, cleaned title, count, last seen,
the triage decision and its reason, links, and time in state. Closed and
stale families sit behind a filter. `/incidents/family` shows the audit
trail for one family.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from html import escape
from typing import Any
from urllib.parse import parse_qs, urlencode

from .lifecycle import CLOSED, STATES, Lifecycle, LifecycleStore, Transition
from .state import DashboardFamilySummary, StateStore, parse_dt, utc_now

STALE_DAYS = 30
VIEWS = ("open", "stale", "closed", "all")


@dataclass(frozen=True)
class Row:
    lifecycle: Lifecycle
    summary: DashboardFamilySummary | None

    @property
    def last_seen(self) -> datetime | None:
        return parse_dt(self.summary.last_seen_at) if self.summary else None

    def stale(self, now: datetime) -> bool:
        seen = self.last_seen
        return seen is not None and now - seen > timedelta(days=STALE_DAYS)


@dataclass(frozen=True)
class Filters:
    view: str
    state: str | None
    service: str | None


def filters_from_query(query: str) -> Filters:
    params = parse_qs(query)
    view = first(params, "view", "open").lower()
    state = first(params, "state", "").lower() or None
    service = first(params, "service", "").strip() or None
    return Filters(
        view=view if view in VIEWS else "open",
        state=state if state in STATES else None,
        service=service,
    )


def load_rows(state: StateStore, lifecycle: LifecycleStore) -> list[Row]:
    summaries = {
        (item.family_type, item.fingerprint): item
        for item in state.list_dashboard_families(family_type="all", limit=5000)
    }
    return [Row(item, summaries.get((item.family_type, item.fingerprint))) for item in lifecycle.list(limit=5000)]


def select(rows: list[Row], filters: Filters, now: datetime) -> list[Row]:
    chosen = []
    for row in rows:
        closed = row.lifecycle.state == CLOSED
        stale = row.stale(now)
        if filters.view == "open" and (closed or stale):
            continue
        if filters.view == "stale" and (closed or not stale):
            continue
        if filters.view == "closed" and not closed:
            continue
        if filters.state and row.lifecycle.state != filters.state:
            continue
        if filters.service and row.lifecycle.service_name != filters.service:
            continue
        chosen.append(row)
    chosen.sort(key=lambda row: row.summary.last_seen_at if row.summary else "", reverse=True)
    return chosen


def render_index_from_state(
    state: StateStore, lifecycle: LifecycleStore, query: str, now: datetime | None = None
) -> str:
    now = now or utc_now()
    filters = filters_from_query(query)
    rows = load_rows(state, lifecycle)
    counts = {view: len(select(rows, Filters(view, None, filters.service), now)) for view in VIEWS}
    chosen = select(rows, filters, now)
    by_state = {name: sum(1 for row in rows if row.lifecycle.state == name and not row.stale(now)) for name in STATES}
    body = [
        "<header><h1>Incidents</h1><a class='muted' href='/health'>health</a></header>",
        "<nav class='views'>",
        *[
            f"<a class='{'on' if view == filters.view else ''}' href='/incidents?{urlencode(query_for(filters, view=view))}'>"
            f"{view} <b>{counts[view]}</b></a>"
            for view in VIEWS
        ],
        "</nav>",
        "<p class='muted states'>"
        + " · ".join(f"{name} {by_state[name]}" for name in STATES if name != CLOSED)
        + f" · stale means no sighting in {STALE_DAYS} days</p>",
        "<table><thead><tr><th>state</th><th>service</th><th>incident</th><th>count</th><th>last seen</th>"
        "<th>decision</th><th>links</th><th>in state</th></tr></thead><tbody>",
    ]
    if not chosen:
        body.append("<tr><td colspan='8' class='empty'>Nothing here.</td></tr>")
    for row in chosen:
        body.append(render_row(row, now))
    body.append("</tbody></table>")
    return page("Incidents", "\n".join(body))


def render_row(row: Row, now: datetime) -> str:
    item = row.lifecycle
    href = "/incidents/family?" + urlencode({"type": item.family_type, "fingerprint": item.fingerprint})
    stale = " <span class='tag'>stale</span>" if row.stale(now) and item.state != CLOSED else ""
    kind = " <span class='tag'>dependency</span>" if item.family_type == "operational" else ""
    return (
        "<tr>"
        f"<td><span class='state s-{esc(item.state)}'>{esc(item.state)}</span>{stale}</td>"
        f"<td>{esc(item.service_name)}</td>"
        f"<td><a href='{esc(href)}'>{esc(item.title)}</a>{kind}</td>"
        f"<td class='num'>{row.summary.count if row.summary else ''}</td>"
        f"<td>{esc(ago(row.last_seen, now))}</td>"
        f"<td>{render_decision(item)}</td>"
        f"<td>{render_links(item.links)}</td>"
        f"<td>{esc(ago(parse_dt(item.state_changed_at), now))}</td>"
        "</tr>"
    )


def render_decision(item: Lifecycle) -> str:
    if not item.decision and not item.reason:
        return "<span class='muted'>untriaged</span>"
    label = f"<b>{esc(item.decision)}</b> " if item.decision else ""
    return label + f"<span class='muted'>{esc(truncate(item.reason or '', 90))}</span>"


def render_links(links: dict[str, Any]) -> str:
    parts = []
    for key, label in (
        ("issue_url", "issue"),
        ("pr_url", "PR"),
        ("suppression_url", "suppression"),
        ("deploy_run_url", "deploy"),
        ("eval_case_url", "eval case"),
    ):
        value = links.get(key)
        if isinstance(value, str) and value.startswith("https://"):
            parts.append(f"<a href='{esc(value)}'>{label}</a>")
    return " · ".join(parts)


def render_family_from_state(
    state: StateStore, lifecycle: LifecycleStore, query: str, now: datetime | None = None
) -> str | None:
    now = now or utc_now()
    params = parse_qs(query)
    family_type = first(params, "type", "")
    fingerprint = first(params, "fingerprint", "")
    if not family_type or not fingerprint:
        raise ValueError("type and fingerprint are required")
    item = lifecycle.get(family_type, fingerprint)
    if item is None:
        return None
    detail = state.get_dashboard_family(family_type=family_type, fingerprint=fingerprint, now=now)
    trail = lifecycle.transitions(family_type, fingerprint)
    summary = detail.summary if detail else None
    body = [
        "<header><h1>Incident</h1><a class='muted' href='/incidents'>all incidents</a></header>",
        "<section class='panel'>",
        f"<h2>{esc(item.title)}</h2>",
        "<dl>",
        f"<dt>state</dt><dd><span class='state s-{esc(item.state)}'>{esc(item.state)}</span> for {esc(ago(parse_dt(item.state_changed_at), now))}</dd>",
        f"<dt>service</dt><dd>{esc(item.service_name)}{' (dependency failure)' if family_type == 'operational' else ''}</dd>",
        f"<dt>decision</dt><dd>{render_decision(item)}</dd>",
        f"<dt>seen</dt><dd>{summary.count if summary else 0} times, first {esc(short(summary.first_seen_at if summary else None))}, last {esc(short(summary.last_seen_at if summary else None))}</dd>",
        f"<dt>links</dt><dd>{render_links(item.links) or '<span class=muted>none</span>'}</dd>",
        f"<dt>fingerprint</dt><dd><code>{esc(item.fingerprint)}</code></dd>",
        "</dl></section>",
        "<section class='panel'><h2>Audit trail</h2><ol class='trail'>",
        *[render_transition(entry) for entry in trail],
        "</ol></section>",
    ]
    if detail is not None and detail.observations:
        body.append(
            "<section class='panel'><h2>Recent sightings</h2><table><thead><tr><th>when</th><th>line</th></tr></thead><tbody>"
        )
        for obs in detail.observations[:15]:
            body.append(
                f"<tr><td>{esc(short(obs.observed_at))}</td><td><code>{esc(truncate(obs.representative_line, 300))}</code></td></tr>"
            )
        body.append("</tbody></table></section>")
    return page(item.title, "\n".join(body))


def render_transition(entry: Transition) -> str:
    arrow = f"{esc(entry.from_state or 'start')} → <b>{esc(entry.to_state)}</b>"
    extra = []
    if entry.decision:
        extra.append(f"decision <b>{esc(entry.decision)}</b>")
    if entry.outcome:
        extra.append(f"outcome {esc(entry.outcome)}")
    if entry.model:
        extra.append(f"model {esc(entry.model)}")
    links = render_links(entry.links)
    actions = ", ".join(
        esc(str(action.get("type", action)) if isinstance(action, dict) else str(action)) for action in entry.actions
    )
    return (
        "<li>"
        f"<div><span class='muted'>{esc(short(entry.at))} · {esc(entry.actor)}</span> {arrow}</div>"
        f"<div>{esc(entry.reason)}</div>"
        + (f"<div class='muted'>{' · '.join(extra)}</div>" if extra else "")
        + (f"<div class='muted'>actions: {actions}</div>" if actions else "")
        + (f"<div>{links}</div>" if links else "")
        + "</li>"
    )


def query_for(filters: Filters, **changes: str) -> dict[str, str]:
    values = {"view": filters.view}
    if filters.service:
        values["service"] = filters.service
    values.update(changes)
    return values


def ago(value: datetime | None, now: datetime) -> str:
    if value is None:
        return ""
    seconds = max(0, int((now - value).total_seconds()))
    if seconds < 3600:
        return f"{seconds // 60}m"
    if seconds < 86400:
        return f"{seconds // 3600}h"
    return f"{seconds // 86400}d"


def short(value: str | None) -> str:
    parsed = parse_dt(value)
    return parsed.strftime("%Y-%m-%d %H:%M UTC") if parsed else ""


def truncate(value: str, limit: int) -> str:
    return value if len(value) <= limit else value[: limit - 1] + "…"


def first(params: dict[str, list[str]], name: str, default: str) -> str:
    values = params.get(name)
    return values[0] if values else default


def esc(value: object) -> str:
    return escape(str(value), quote=True)


def page(title: str, body: str) -> str:
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(title)}</title>
<style>
  :root {{ color-scheme: light; --bg:#f7f8fa; --panel:#fff; --text:#18212f; --muted:#657083; --line:#d8dee8; --blue:#1f5fbf; }}
  body {{ margin:0; background:var(--bg); color:var(--text); font:14px/1.45 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif; }}
  header {{ display:flex; align-items:baseline; justify-content:space-between; padding:20px 24px 8px; }}
  h1 {{ margin:0; font-size:22px; }} h2 {{ margin:0 0 10px; font-size:16px; }}
  a {{ color:var(--blue); text-decoration:none; }} a:hover {{ text-decoration:underline; }}
  .muted {{ color:var(--muted); }}
  .views {{ display:flex; gap:6px; padding:0 24px; }}
  .views a {{ padding:6px 12px; border:1px solid var(--line); border-radius:6px; background:var(--panel); color:var(--text); }}
  .views a.on {{ background:var(--text); color:#fff; border-color:var(--text); }}
  .states {{ padding:0 24px; margin:8px 0 12px; font-size:12px; }}
  table {{ width:calc(100% - 48px); margin:0 24px 20px; border-collapse:collapse; background:var(--panel); border:1px solid var(--line); }}
  .panel table {{ width:100%; margin:0; }}
  th, td {{ text-align:left; padding:8px 10px; border-bottom:1px solid var(--line); vertical-align:top; }}
  th {{ font-size:12px; color:var(--muted); font-weight:600; }}
  td.num {{ text-align:right; font-variant-numeric:tabular-nums; }}
  .empty {{ color:var(--muted); text-align:center; padding:24px; }}
  .state {{ display:inline-block; padding:1px 8px; border-radius:10px; font-size:12px; font-weight:600; background:#e8edf5; }}
  .s-new {{ background:#fde2e1; color:#8a1c14; }} .s-reopened {{ background:#fbd5d5; color:#7a0f0f; }}
  .s-triaged {{ background:#fff1cc; color:#7a5200; }} .s-fixing {{ background:#dbeafe; color:#1e40af; }}
  .s-verifying {{ background:#e0f2e9; color:#1d6b43; }} .s-closed {{ background:#eceff3; color:#4b5563; }}
  .tag {{ font-size:11px; color:var(--muted); border:1px solid var(--line); border-radius:8px; padding:0 6px; margin-left:4px; }}
  .panel {{ background:var(--panel); border:1px solid var(--line); border-radius:8px; margin:0 24px 16px; padding:16px; }}
  dl {{ display:grid; grid-template-columns:110px 1fr; gap:6px 12px; margin:0; }} dt {{ color:var(--muted); }} dd {{ margin:0; }}
  .trail {{ margin:0; padding-left:18px; }} .trail li {{ margin-bottom:10px; }}
  code {{ font:12px/1.4 ui-monospace,Menlo,monospace; word-break:break-word; }}
</style>
</head>
<body>
{body}
</body>
</html>
"""
