# Architecture

`homelab-sre-agent` is the middle of a small event pipeline. The log watcher is
the detector; the SRE agent is the incident coordinator; GitHub and the
configured model provider are the review and autofix surfaces.

## Pipeline View

```mermaid
flowchart LR
    logs["Docker container logs"] --> watcher["homelab-log-watcher"]
    watcher -- "incident webhook" --> sre["homelab-sre-agent pod"]

    sre --> state["SQLite state\nincidents, recurrence,\ncomments, dispatches"]
    dashboard["Read-only incident dashboard"] --> state
    dashboard -- "best-effort issue/PR lookup" --> github
    sre --> localdiag["NAS diagnostic bundles\nfull local logs"]
    sre --> route{"code-fix or\noperational?"}
    route -- "code-fix candidate" --> github
    route -- "operational/downstream" --> helpers
    sre -- "create/update issues\ncomments, labels" --> github["GitHub Issues"]
    sre -- "poll approval labels" --> github
    sre -- "phone notification\napproval buttons" --> helpers["homelab-functions\nHome Assistant helpers"]
    helpers -- "mobile action events" --> sre
    sre -- "upload incident-time\ndiagnostic summary" --> s3["Private S3 diagnostics bucket"]
    sre -- "repository_dispatch\nwith pre-signed URL" --> workflow["GitHub Actions\nSRE investigation"]
    workflow -- "GET allowlisted\ndiagnostic summary" --> s3
    workflow --> model["Model provider\nxAI Grok by default"]
    model -- "draft PR or no-change comment" --> github
    model -- "routing metadata suggestion" --> github
    github -- "approved metadata label" --> metapr["Routing metadata\nPR workflow"]
    metapr -- "reviewed PR" --> config["homelab-config"]
```

## Service Boundaries

### `homelab-log-watcher`

Owns detection:

- Tails Docker logs.
- Matches configured patterns.
- Emits structured incident webhooks.
- Provides the original container, severity, matched pattern, timestamps, and
  source fingerprint.

It should stay simple. It should not decide recurrence, suppression, GitHub
issue lifecycle, or autofix dispatch.

### `homelab-sre-agent`

Owns incident coordination:

- Receives incident webhooks.
- Matches incidents to service metadata from `homelab-config`.
- Collects Docker log context through the local Docker socket.
- Writes full diagnostic bundles on NAS disk.
- Computes stable incident families and recurrence summaries.
- Classifies obvious downstream dependency failures as operational notify-only
  events instead of source-repo code issues.
- Creates or updates GitHub issues and comments.
- Sends phone notifications through `homelab-functions`.
- Polls GitHub labels for approved autofix.
- Uploads the bounded S3 diagnostic summary when a code-fix issue is created or
  updated.
- On approval, signs the stored diagnostic object and dispatches the
  investigation workflow.
- Serves a read-only `/incidents` dashboard over local SQLite state and
  best-effort GitHub issue/PR lookups.

The dashboard is an inspection lens. It does not create issues, approve
autofix, retry dispatches, edit routing metadata, or own project management.

### `homelab-functions` / Home Assistant

Owns user notification delivery:

- Sends phone notifications.
- Carries approval button actions back through Home Assistant mobile app events.
- Does not own SRE issue state or GitHub dispatch policy.

### GitHub Issues

Owns the durable human review surface:

- Redacted issue body in a private repository.
- Labels such as `sre:autofix-approved` and `sre:human-investigating`.
- Reviewed routing labels such as `sre:metadata-suggested` and
  `sre:metadata-approved`.
- SRE agent comments explaining repeats, blocks, dispatches, or no-change
  outcomes.

### Private S3 Diagnostics Bucket

Owns temporary diagnostic handoff for an approved investigation:

- Receives bounded diagnostic summaries from the NAS over outbound HTTPS.
- Serves one object through a short-lived pre-signed URL.
- Does not expose the NAS or local network.

### GitHub Actions / model provider

Owns approved investigation:

- Fetches GitHub issue context.
- Fetches diagnostic context from S3 only when the URL host is allowlisted.
- Runs the configured model provider against the source repo. The default is
  xAI Grok (`grok-4.7`).
- Opens a draft PR only when it finds a high-confidence code/config change.
- Posts a no-change investigation comment when it cannot justify a fix.

## Event Ordering

1. Log watcher detects a matching Docker log event.
2. Log watcher sends an incident webhook to SRE agent.
3. SRE agent writes local diagnostics and classifies the incident.
4. Code-fix candidates create or update a GitHub issue. Operational/downstream
   incidents record local recurrence and notify with cooldown, but do not create
   a source-repo issue.
5. A human approves autofix by applying `sre:autofix-approved` or pressing the
   phone approval action.
6. SRE agent polls GitHub, sees approval, checks cooldowns and daily limits.
7. SRE agent signs the stored S3 diagnostic summary with a temporary URL.
8. SRE agent sends `repository_dispatch` to the source repo with issue metadata
   and the diagnostic URL.
9. GitHub Actions fetches the SRE context and runs the configured model.
10. The model opens a draft PR or comments investigation findings without code
   changes.

If the model determines the right fix is private routing metadata, it comments with
structured YAML and applies `sre:metadata-suggested` instead of opening a weak
source-repo PR. A human can apply `sre:metadata-approved` or manually dispatch
the routing metadata workflow, which opens a reviewed `homelab-config` PR and
never pushes directly to `main`.

## Directionality

All cloud communication is outbound from the NAS or outbound from GitHub
Actions:

- NAS to GitHub: issues, labels, dispatch.
- NAS to S3: incident-time diagnostic summary upload.
- NAS to `homelab-functions`: notification request.
- GitHub Actions to S3: diagnostic summary download.

There is no inbound cloud-to-NAS path for the investigation workflow.
