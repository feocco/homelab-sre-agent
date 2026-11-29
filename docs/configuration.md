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
- Keeps autofix dispatch disabled unless service metadata sets `sre.autofix:
  true` and an issue receives the `sre:autofix-approved` label.
- Polls GitHub for approved SRE issues every `SRE_APPROVAL_POLL_SECONDS`.
- Serves a read-only incident dashboard at `/incidents` on the same HTTP
  service. Keep this route on the private homelab path.

## Core Runtime Variables

```text
SRE_STATE_PATH=/app/state/sre-agent.sqlite3
SRE_SERVICE_METADATA_PATH=/app/config/services.yaml
SRE_DIAGNOSTIC_DIR=/app/state/diagnostics
SRE_DIAGNOSTIC_REFERENCE_ROOT=/volume1/docker/homelab-config/homelab-sre-agent/data/diagnostics
SRE_DEFAULT_ISSUE_REPO=feocco/homelab-config
SRE_DRY_RUN=false
SRE_DOCKER_LOG_TAIL=200
SRE_INVESTIGATION_COOLDOWN_SECONDS=86400
SRE_ISSUE_COMMENT_COOLDOWN_SECONDS=3600
SRE_OPERATIONAL_NOTIFICATION_COOLDOWN_SECONDS=3600
SRE_CODEX_GLOBAL_DAILY_LIMIT=5
SRE_APPROVAL_POLL_SECONDS=120
SRE_ISSUE_NOTIFICATIONS_ENABLED=true
SRE_PHONE_APPROVALS_ENABLED=true
SRE_HTTP_TIMEOUT_SECONDS=10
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
incident coordinator. It is intentionally read-only: no approval, retry, issue
creation, or routing metadata actions are exposed from the UI.

Expose `/incidents` only through the private homelab route used for this
service. Do not publish it as a public Cloudflare route; it contains redacted
representative log lines, local diagnostic references, and GitHub issue
metadata.

## Diagnostic Handoff Variables

```text
SRE_DIAGNOSTIC_PUBLISH_ENABLED=true
SRE_DIAGNOSTIC_S3_BUCKET=feocco-homelab-sre-diagnostics-010746654656
SRE_DIAGNOSTIC_S3_REGION=us-east-1
SRE_DIAGNOSTIC_S3_PREFIX=diagnostics
SRE_DIAGNOSTIC_URL_TTL_SECONDS=3600
SRE_DIAGNOSTIC_RETENTION_DAYS=14
```

Diagnostic S3 objects are uploaded when a code-fix issue is created or updated.
The app stores the S3 object key and signs a temporary URL only after autofix is
approved. Object cleanup belongs to the S3 bucket lifecycle policy; the current
bucket policy expires diagnostic objects after 14 days.
`SRE_DIAGNOSTIC_RETENTION_DAYS` should match that lifecycle window so dispatch
payloads can tell the investigation when the private diagnostic summary is
expected to expire.

The investigation workflow fetches that pre-signed URL only when the host is
exactly one of the virtual-hosted names for this bucket. The allowlist lives in
`homelab_sre_agent/diagnostic_url.py` and is not taken from the dispatch
payload. Other URLs are rejected. The URL is not written into the workflow
logs.

## Model Provider

The investigation workflow calls a provider adapter. These variables select
the provider, the model, and the environment variable that holds the API key.
The key value stays in that variable or in the GitHub Actions secret passed as
`model-api-key`. It is not written into the repository.

```text
SRE_MODEL_PROVIDER=xai
SRE_MODEL_NAME=grok-4.7
SRE_MODEL_API_KEY_NAME=XAI_API_KEY
```

`xai` and `openai` are the built-in providers. Both use their official HTTPS
chat endpoint. Adding another provider means adding that endpoint in
`homelab_sre_agent/model_provider.py`. The workflow does not accept an arbitrary
base URL, so a repository variable cannot redirect the API key.

Required secrets:

```text
AWS_ACCESS_KEY_ID
AWS_SECRET_ACCESS_KEY
GITHUB_APP_PRIVATE_KEY_B64
HOMELAB_FUNCTIONS_TOKEN
SRE_INCIDENT_TOKEN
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
not create a source-repo issue or dispatch autofix.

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

If the investigation is running in the source repo and determines that routing
metadata is the right change, it should report the exact YAML to add in
`homelab-config` instead of opening a source-repo PR that only suppresses the
error.

The reviewed Auto-PR path uses two labels:

- `sre:metadata-suggested`: the investigation found an operational route and
  posted exact YAML in the source issue.
- `sre:metadata-approved`: a human approved opening a `homelab-config` PR from
  the suggested YAML.

The metadata workflow can also be run manually with an issue repo and issue
number. It validates the suggestion, updates only the matching service in
`services/homelab-sre-agent/services.yaml`, skips duplicate rules, and opens a
reviewed `homelab-config` PR. It does not push directly to `main`.
