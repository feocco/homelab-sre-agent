# Diagnostic Handoff Security

The diagnostic handoff exists to give an approved investigation enough context
without giving it access to the NAS or local network. The repository is private.

## Plain-English Model

The SRE agent opens a GitHub issue when an incident is reported. Issues live in
private repositories. The issue body stays redacted and includes only redacted
issue context plus a local NAS diagnostic reference.

Operational/downstream incidents are different: the SRE agent still writes the
local NAS diagnostic bundle and recurrence state, but it does not create a
GitHub issue or publish an S3 handoff. Those events send cooldown-controlled
phone notifications only.

The `/incidents` dashboard reads local SQLite state and shows redacted
representative lines, diagnostic references, GitHub issue links, approval token
status, and dispatch history. It does not expose full NAS diagnostic bundles and
does not sign S3 URLs. Keep the dashboard on the private homelab route, not a
public Cloudflare path.

For code-fix candidate incidents, the SRE agent uploads a bounded diagnostic
summary to private S3 when it creates or updates the GitHub issue. It stores the
S3 object key in local SQLite state, not a long-lived URL.

The URL handoff happens later, when an autofix is approved and the NAS-hosted
SRE agent dispatches the investigation workflow. At dispatch time, the SRE agent
creates a short-lived pre-signed URL for the stored object. The URL is passed
in the `repository_dispatch` payload. The workflow fetches it only when the host
exactly matches a known diagnostic bucket host. The allowlist is fixed in
`homelab_sre_agent/diagnostic_url.py`. It is not taken from the dispatch
payload, and redirects are rejected. The URL is not written into the workflow
logs.

S3 is not connecting to the model provider. The workflow makes one outbound
HTTPS GET to the allowlisted host using the temporary signed URL. The NAS is
not exposed publicly, and the workflow does not receive SSH access, Docker
socket access, or AWS credentials.

## Network Path

```text
homelab-log-watcher -> homelab-sre-agent
  local Docker log incident webhook

homelab-sre-agent -> GitHub
  create/update issue, poll approval labels, dispatch workflow

homelab-sre-agent -> S3
  outbound HTTPS upload of incident-time diagnostic summary

GitHub Actions -> S3
  outbound HTTPS GET of an allowlisted pre-signed URL
```

There is no inbound path from GitHub Actions or the model provider to the NAS.

## Why The Private Bucket Is Fetchable

The bucket is private and has S3 Block Public Access enabled. The object is still
fetchable by the workflow because the NAS-side SRE agent signs a pre-signed URL
using its AWS credential. That URL temporarily delegates `GetObject` permission
for one object. Anyone without the URL still has no public bucket access.

## What Is Uploaded

The S3 object is a diagnostic summary for the investigation, not the raw full local log
bundle. It includes issue metadata, deployment metadata, recurrence counts, and
the local diagnostic reference. Full diagnostic bundles remain on the NAS.

Notify-only operational incidents are not uploaded to S3 in v1 because there is
no approved investigation and no cloud workflow that needs the context.

GitHub issues are private because the repositories are private. They still need
strict redaction: issue text is copied into comments, pull requests, and model
prompts, and a pre-signed URL is bearer-style access while it is valid. The S3
object is private and short-lived, and it should still be bounded and avoid
unnecessary secrets.

## Security Controls

- S3 Block Public Access is enabled.
- Default bucket encryption is enabled.
- The bucket policy denies non-TLS requests.
- Diagnostic objects expire automatically through bucket lifecycle policy.
- The NAS IAM credential is scoped to the diagnostic prefix.
- GitHub Actions does not receive AWS credentials.
- The workflow receives only a temporary URL for one object and fetches it only
  from an allowlisted diagnostic host.
- If diagnostic publishing fails, the investigation still runs from GitHub issue
  context and must state that diagnostics were unavailable.

## Downsides

- A pre-signed URL is bearer access until it expires. Anyone who obtains it can
  read that object during the TTL.
- Diagnostic data leaves the local network and lands in AWS S3.
- If the NAS AWS key leaks, an attacker can read/write under the allowed
  diagnostic prefix until the key is revoked.
- If diagnostic summary generation includes too much context, sensitive details
  could be exposed to the workflow.
- S3 object metadata and access events may exist in AWS billing/logging surfaces.

## Retention And Cleanup

Cleanup is handled by S3 lifecycle policy, not by the app. The bucket should
expire objects under the diagnostic prefix automatically; the current deployment
uses a 14-day expiration. This keeps delayed approvals usable for a short period
without storing diagnostic summaries indefinitely.

If an approval happens after the lifecycle window, the SRE workflow should run
without a diagnostic URL and state that the private diagnostic summary expired.
The local NAS diagnostic bundle may still exist separately, depending on NAS
cleanup policy.

## Current Tradeoff

This is a deliberate middle ground: an approved investigation gets better
incident context, but only after explicit approval and without any route into
the local network. The S3 object exists before approval, but it remains private
and unreadable to the workflow until the NAS signs a short-lived URL. For now,
a least-privilege long-lived IAM access key is acceptable. If this pattern
expands, move toward short-lived AWS credentials and stricter object-level
audit.
