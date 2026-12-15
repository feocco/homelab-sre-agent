# Configuration

Runtime configuration for the deployed service belongs in the private
`homelab-config` repo:

- Non-secret values: `homelab-sre-agent/.env.config`
- Secret contract: `service-secrets.yaml`
- Local ignored secret values: `homelab-sre-agent/.env`
- NAS-rendered runtime file: `/volume1/docker/homelab-config/homelab-sre-agent/.env`

This private app repo should keep only examples and the code contract.

## Defaults

- Runs on `SERVICE_PORT=8094`.
- Stores state in SQLite at `SRE_STATE_PATH`.
- Stores full local diagnostic bundles under `SRE_DIAGNOSTIC_DIR`; GitHub
  issues include only a redacted representative line and local bundle reference.
- Reads private service metadata from `SRE_SERVICE_METADATA_PATH` on every
  incident.
- Ignores containers that do not match an explicitly enabled metadata service.
- Starts in `SRE_DRY_RUN=true`, recording intended GitHub actions without
  writing to GitHub.
- Creates one issue per incident family/episode so traceback bursts and repeat
  observations update the same issue.
- Routes obvious downstream dependency failures to notify-only operational
  records instead of source-repo GitHub issues.
- Bundles repeated episode updates into at most one GitHub comment per
  `SRE_ISSUE_COMMENT_COOLDOWN_SECONDS`.
- Bundles repeated operational notifications into at most one phone notification
  per `SRE_OPERATIONAL_NOTIFICATION_COOLDOWN_SECONDS`.
- Hands new and reopened families to the incident worker at
  `SRE_INCIDENT_WORKER_URL`, authenticated with `SRE_WORKER_TOKEN`.
- Closes verifying families after their quiet window, checked every
  `SRE_LIFECYCLE_SWEEP_SECONDS`. The same sweep moves a `fixing` family to
  `verifying` when an active suppression now matches that family, so a merged
  suppression deploy starts the quiet window without a manual worker call.
- Skips lines that match an active entry in `SRE_SUPPRESSIONS_PATH`.
- Serves a read-only incident dashboard at `/incidents` on the same HTTP
  service. Keep this route on the private homelab path.
- Treats `SRE_LOCAL_HOST` (default `macmini`) as this machine. Availability
  alerts read container state only for that host.

## Core Runtime Variables

```text
SRE_STATE_PATH=/app/state/sre-agent.sqlite3
SRE_SERVICE_METADATA_PATH=/app/config/services.yaml
SRE_DIAGNOSTIC_DIR=/app/state/diagnostics
SRE_DIAGNOSTIC_REFERENCE_ROOT=/volume1/docker/homelab-config/homelab-sre-agent/data/diagnostics
SRE_DEFAULT_ISSUE_REPO=feocco/homelab-config
SRE_DRY_RUN=false
SRE_DOCKER_LOG_TAIL=200
SRE_ISSUE_COMMENT_COOLDOWN_SECONDS=3600
SRE_OPERATIONAL_NOTIFICATION_COOLDOWN_SECONDS=3600
SRE_ISSUE_NOTIFICATIONS_ENABLED=false
SRE_INCIDENT_WORKER_URL=http://homelab-incident-worker:8095
SRE_LIFECYCLE_SWEEP_SECONDS=900
SRE_SUPPRESSIONS_PATH=/app/config/suppressions.yaml
SRE_HTTP_TIMEOUT_SECONDS=10
SRE_LOCAL_HOST=macmini
GITHUB_AUTH_MODE=app
GITHUB_APP_ID=<app-id>
GITHUB_APP_INSTALLATION_ID=<installation-id>
GITHUB_API_URL=https://api.github.com
HOMELAB_FUNCTIONS_URL=http://nasfeo:8091
SERVICE_HOST=0.0.0.0
SERVICE_PORT=8094
LOG_LEVEL=INFO
```

## Dashboard Route

The dashboard is built into the SRE agent and reads the same SQLite state as the
incident coordinator. It is intentionally read-only: state changes come only through the
authenticated worker API.

Expose `/incidents` only through the private homelab route used for this
service. Do not publish it as a public Cloudflare route; it contains redacted
representative log lines, local diagnostic references, and GitHub issue
metadata.

Required secrets:

```text
GITHUB_APP_PRIVATE_KEY_B64
HOMELAB_FUNCTIONS_TOKEN
SRE_INCIDENT_TOKEN
SRE_WORKER_TOKEN
```

Keep secret values out of git. Upload them through the `homelab-config` secret
workflow and validate with:

```bash
./scripts/check-service-secrets
./scripts/test-deploy-tooling
```

## Service Routing Metadata

Service metadata can classify dependency failures as operational notify-only
events. These events still write local diagnostics and recurrence state, but do
not create a source-repo issue.

```yaml
services:
  homelab-sre-agent:
    containers: [homelab-sre-agent]
    source:
      repo: feocco/homelab-sre-agent
    sre:
      enabled: true
      routing:
        operational_dependencies:
          - dependency: homelab-functions
            pattern: "homelab.client.HomelabFunctionsError: 500 Internal Server Error"
            reason: "homelab-functions is unavailable; route as an operational dependency alert."
```

Rules are matched against the representative log line before issue creation.
Use them for clear downstream/service-unavailable cases, not for unknown
exceptions that need source-code investigation.

## Updating Routing Metadata

When a source-repo SRE issue turns out to be operational noise, the fix usually
belongs in private `homelab-config` metadata, not in the app repo that happened
to log the downstream error.

Use this path:

1. Confirm the incident is a dependency or platform symptom, such as a known
   upstream service being unavailable, DNS temporarily failing, or a connection
   timeout that already has retry/backoff.
2. Do not add source code that only hides the symptom unless the app is logging
   at the wrong level or mishandling retries.
3. Add a narrow `sre.routing.operational_dependencies` rule for the affected
   service in `homelab-config`.
4. Keep the `pattern` specific enough that unrelated exceptions still become
   code-fix issues.

The incident worker follows the same rule: it records the family as noise and
drafts the `homelab-config` change instead of a source-repo PR that only hides
the error.
