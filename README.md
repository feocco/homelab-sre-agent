# homelab-sre-agent

Small incident coordinator for homelab log events.

`homelab-log-watcher` stays responsible for Docker log matching and incident
webhook delivery. This service receives structured incidents, fingerprints each
error family without a model call, enriches it with Docker log context and
deployment metadata, and creates or updates a GitHub issue.

Every family moves through a triage lifecycle: `new`, `triaged` (noise or
actionable, with a reason), `fixing`, `verifying`, `closed`, and `reopened`.
Each move writes one row to the `transitions` audit table. New and reopened
families go to
[`homelab-incident-worker`](https://github.com/feocco/homelab-incident-worker),
an Agent SDK worker that triages them and drafts fix pull requests. Nothing
here merges or deploys. A verifying family closes, with its GitHub issue,
once it stays quiet for its window.

## Docs

Runtime configuration lives in the private `homelab-config` repo. This private
repo documents the contract and examples only:

- [`docs/architecture.md`](docs/architecture.md): event pipeline, service
  boundaries, and external connections.
- [`docs/configuration.md`](docs/configuration.md): environment variables and
  `homelab-config` ownership.

## Incident API

`POST /v1/incidents` accepts the payload emitted by `homelab-log-watcher`.
Authorization uses `Authorization: Bearer <SRE_INCIDENT_TOKEN>` when a token is
configured.

`GET /docs` serves browser-friendly API notes for the HTTP API, and
`GET /openapi.json` serves the matching OpenAPI 3.1 schema.

## Incident Dashboard

`GET /incidents` serves a read-only triage list over the local SQLite state:
state, service, cleaned title, count, last seen, decision and reason, links,
and time in state, with open, stale, closed, and all views.
`/incidents/family` shows one family's audit trail.

## Worker API

`/v1/worker/incidents` lists, reads, and transitions families for the incident
worker. It needs `Authorization: Bearer <SRE_WORKER_TOKEN>` and answers 503
when the token is unset.

## Suppressions

Known noise that cannot be fixed in the app's code is listed in
`suppressions.yaml` (path `SRE_SUPPRESSIONS_PATH`, default
`/app/config/suppressions.yaml`). Each entry needs `id`, `service`, `match` (a
regular expression), `reason`, and `expires` (an ISO date at most 90 days out).
An entry without them, or past its expiry, is ignored, so noise comes back
instead of hiding forever.

## Metadata

Private deployment metadata belongs in `homelab-config`, not this private app
repo. See `examples/services.yaml` for the supported shape.

The metadata file is mounted read-only into the container and reloaded for each
incident. A normal `homelab-config` deploy is enough to update mappings,
and runbook links; the SRE agent does not need a code
change for metadata-only edits.

Services must set `sre.enabled: true` to create or update issues. Unknown
containers, and metadata entries without `sre.enabled: true`, are ignored by
the SRE agent.

## Run Locally

```bash
python -m pip install -e .[test]
python -m pytest
python -m homelab_sre_agent
```

Health check:

```bash
curl http://localhost:8094/health
```

Dashboard:

```bash
open http://localhost:8094/incidents
```

Service docs:

```bash
open http://localhost:8094/docs
```
