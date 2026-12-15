# Architecture

`homelab-sre-agent` turns raw error lines into tracked error families, and
`homelab-incident-worker` decides what each family is and drafts the fix.

```mermaid
flowchart LR
    watcher["homelab-log-watcher\n(one per Docker host)"] -- "POST /v1/incidents\n(queued and retried)" --> sre["homelab-sre-agent"]
    sre --> state["SQLite state\nincidents, recurrence,\nlifecycle, transitions"]
    sre -- "create / update / close issues" --> github["GitHub issues"]
    sre -- "POST /v1/channels/incident/triage\n(new or reopened)" --> worker["homelab-incident-worker\n(Agent SDK)"]
    worker -- "worker API: list, read,\nrecord transitions" --> sre
    worker -- "cloud agent brief" --> prs["Pull requests\n(reviewed, never auto-merged)"]
    config["homelab-config\nservices.yaml, suppressions.yaml"] -- "read-only mount" --> sre
```

## Lifecycle

| State | Meaning | Who moves it |
| --- | --- | --- |
| `new` | First sighting of a fingerprint | sre-agent, no model call |
| `triaged` | `noise` or `actionable`, with a reason | incident worker |
| `fixing` | A pull request is open | incident worker |
| `verifying` | The fix is deployed; waiting for the quiet window | sre-agent sweep when a matching suppression is live, or the incident worker |
| `closed` | Quiet for the window (default 72 hours), or nothing to fix | sre-agent sweep, or the worker with a reason |
| `reopened` | Seen again after `verifying` or `closed`; an automatic eval case | sre-agent |

Every move writes a `transitions` row: actor, from and to, decision, reason,
inputs, actions, links, outcome, model, and prompt version. `/incidents`
shows the list; `/incidents/family` shows the trail.

## Boundaries

- The watcher detects and delivers. It keeps undelivered incidents in an
  on-disk outbox and retries them.
- The sre-agent fingerprints, deduplicates, stores, and owns the GitHub issue.
  A GitHub failure records the incident anyway. Log incidents do not run a model.
  An alert labelled `investigate: availability` is different: `POST /v1/alerts/availability`
  reads evidence for the rule that fired, then phones one cause. Container state
  is read only for the local host (`SRE_LOCAL_HOST`). Probe queries include the
  alert host. The rule picks the evidence: probe down and target down read that
  container state, the probe and recent commits; container restart reads the
  container's start time, restart count and the deploy runs near it; OOM does
  the same; root disk high reads Prometheus filesystem usage and, on the local
  host, Docker's `/system/df`. One unreachable remote host is one phone page.
  A repeat of that outage keeps the same phone tag. Alerts that start within
  15 minutes of that outage stay on the same page. A later outage pages again.
  The cause comes from the incident worker, then a configured model, then a
  rule over the evidence. A host that is unreachable skips the worker and the
  model. It never restarts a container, prunes anything or starts a deploy. If
  every source fails, the phone says investigation unavailable.
- The worker owns judgement. It has no shell or file tools; it can read the
  worker API, record transitions, and brief a cloud agent that opens a PR.
- Suppressions live in `homelab-config`, each with a reason and an expiry.
  Expired entries stop matching.

## Network

- Watcher to sre-agent: tailnet or local Docker network, bearer token.
- sre-agent and worker: local Docker network on the Mac mini, shared
  `SRE_WORKER_TOKEN`.
- sre-agent to GitHub: issues and labels.
- Worker to Cursor: model turns and cloud agents.

Diagnostic bundles stay on the host. The worker reads a redacted tail through
the worker API.
