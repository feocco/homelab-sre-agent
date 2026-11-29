# Authenticated incident intake and triage

The service accepts a log-watcher incident, records local state and diagnostics,
creates or reuses an issue, records the family in the triage lifecycle, and hands
new families to the incident worker.

## Sub-features

- Bearer-token authorization when `SRE_INCIDENT_TOKEN` is configured.
- A 12-property incident shape with three envelope properties and nine
  properties under `incident`.
- Service metadata matching, SQLite recurrence state, and diagnostic creation.
- Lifecycle state `new` and one triage handoff per new or reopened family.
- The worker API (`/v1/worker/incidents`) behind `SRE_WORKER_TOKEN`: queue,
  detail with audit trail, and validated transitions.
- HTTP 422 with a JSON error body for an incident body that cannot be processed.

## How to get to it (user POV)

Send `POST /v1/incidents` with `Content-Type: application/json` and
`Authorization: Bearer <token>`. The caller is normally
`homelab-log-watcher`. The worker API caller is `homelab-incident-worker`.

## Driving it with HTTP

Run the complete helper:

```bash
.venv/bin/python .cursor/skills/verify-homelab-sre-agent/verify.py run
```

The expected end state is one HTTP 200 intake response with lifecycle `new`,
one captured triage handoff, a worker transition to `triaged` recorded in the
audit trail, a 422 for a disallowed transition, and a 422 for malformed JSON.

## Gotchas

The worker API answers 503 when `SRE_WORKER_TOKEN` is unset, so the helper
always starts the child with a scratch worker token.
