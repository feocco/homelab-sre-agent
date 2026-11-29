"""Run one SRE investigation through the configured model provider."""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .diagnostic_url import diagnostic_context, fetch_diagnostic_text, redact_presigned_urls
from .model_provider import (
    ChatProvider,
    ModelConfigError,
    ModelProviderError,
    ModelSettings,
    load_api_key,
    provider_for,
    settings_from_env,
)

MAX_TURNS = 8
MAX_READ_CHARS = 20_000
MAX_LIST = 200
MAX_SEARCH_MATCHES = 20
MAX_SEARCH_FILE_BYTES = 200_000
MAX_FILES = 20
MAX_FILE_CHARS = 200_000
MAX_TEXT_CHARS = 60_000
MAX_CONTEXT_CHARS = 1_000_000

SKIP_DIRS = frozenset(
    {
        ".git",
        ".codex",
        "codex-output",
        ".homelab-sre-agent",
        "__pycache__",
        ".venv",
        "venv",
        "node_modules",
        "dist",
    }
)

SYSTEM_PROMPT = """You investigate a homelab SRE incident in the checked-out source repository.
Reply with one JSON object and no other text.
Actions:
{"action":"list","path":"."}
{"action":"read","path":"relative/file"}
{"action":"search","query":"literal text"}
{"action":"done","findings":"markdown","pr_body":"markdown or empty","routing_metadata_yaml":"yaml or empty","files":[{"path":"relative/file","content":"full file"}]}
Read the SRE context before deciding. Use list, read, and search instead of scanning the whole repository.
Make the smallest change that addresses the incident. Do not run shell commands.
If the evidence points to operational routing metadata instead of a source change, leave files empty and put the suggestion in routing_metadata_yaml.
That YAML uses source_issue_url, service, dependency, pattern, reason, and evidence.
When files is non-empty, pr_body must include ## Issue, ## Root Cause, ## Evidence, ## Fix Logic, ## Validation, and ## Remaining Uncertainty.
Do not use the words Closes, Fixes, or Resolves.
Do not include secrets, credentials, or pre-signed URLs in findings, pr_body, or files.
"""


class PathRejected(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def main(
    env: Mapping[str, str] | None = None,
    workspace: Path | None = None,
    provider: ChatProvider | None = None,
    fetch=fetch_diagnostic_text,
) -> int:
    mutable = dict(os.environ if env is None else env)
    root = Path.cwd() if workspace is None else workspace
    try:
        settings = settings_from_env(mutable)
        api_key = load_api_key(settings, mutable)
    except ModelConfigError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    context_path = root / ".codex" / "homelab-sre-context.md"
    if not context_path.is_file():
        print("investigation context is missing", file=sys.stderr)
        return 1
    note = _sanitize(diagnostic_context(mutable.pop("DIAGNOSTIC_URL", ""), fetch=fetch), api_key)
    context = redact_presigned_urls(context_path.read_text(encoding="utf-8"))
    if len(context) > MAX_CONTEXT_CHARS:
        context = context[:MAX_CONTEXT_CHARS] + "\n[truncated]\n"
    combined = context.rstrip() + "\n\n" + note + "\n"
    context_path.write_text(combined, encoding="utf-8")
    print(
        f"model provider {settings.provider} model {settings.model_name} key {settings.api_key_name}",
        file=sys.stderr,
    )
    chat = provider if provider is not None else provider_for(settings.provider)
    try:
        run_investigation(root, settings=settings, api_key=api_key, provider=chat, context=combined)
    except ModelProviderError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return 0


def run_investigation(
    workspace: Path,
    *,
    settings: ModelSettings,
    api_key: str,
    provider: ChatProvider,
    context: str,
) -> None:
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": _sanitize(context, api_key)},
    ]
    last_text = ""
    for _ in range(MAX_TURNS):
        raw = _sanitize(provider.complete(model=settings.model_name, api_key=api_key, messages=messages), api_key)
        last_text = raw
        try:
            action = parse_action(raw)
        except (json.JSONDecodeError, ValueError):
            write_outputs(workspace, findings=raw or "The model returned no findings.", api_key=api_key)
            return
        kind = action.get("action")
        if kind == "done":
            write_outputs(
                workspace,
                findings=_text_field(action, "findings") or "The model finished without findings.",
                pr_body=_text_field(action, "pr_body"),
                routing_metadata_yaml=_text_field(action, "routing_metadata_yaml"),
                files=action.get("files"),
                api_key=api_key,
            )
            return
        observation = _sanitize(observe(workspace, action), api_key)
        messages.append({"role": "assistant", "content": raw})
        messages.append({"role": "user", "content": observation})
    write_outputs(
        workspace,
        findings=(
            "Investigation stopped after the tool limit without a completed result.\n\n" + (last_text or "")
        ).strip(),
        api_key=api_key,
    )


def parse_action(text: str) -> dict[str, Any]:
    candidate = text.strip()
    if candidate.startswith("```"):
        lines = candidate.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        candidate = "\n".join(lines).strip()
    try:
        data = json.loads(candidate)
    except json.JSONDecodeError:
        start = candidate.find("{")
        end = candidate.rfind("}")
        if start < 0 or end <= start:
            raise
        data = json.loads(candidate[start : end + 1])
    if not isinstance(data, dict):
        raise ValueError("model response is not an object")
    return data


def observe(workspace: Path, action: Mapping[str, Any]) -> str:
    kind = action.get("action")
    if kind == "list":
        path = action.get("path", ".")
        return list_workspace(workspace, path if isinstance(path, str) else ".")
    if kind == "read":
        path = action.get("path", "")
        return read_workspace_file(workspace, path if isinstance(path, str) else "")
    if kind == "search":
        query = action.get("query", "")
        return search_workspace(workspace, query if isinstance(query, str) else "")
    return "unsupported action"


def write_outputs(
    workspace: Path,
    *,
    findings: str,
    api_key: str,
    pr_body: str = "",
    routing_metadata_yaml: str = "",
    files: Any = None,
) -> None:
    output = workspace / "codex-output"
    output.mkdir(parents=True, exist_ok=True)
    notes = [_cap(_sanitize(findings, api_key), MAX_TEXT_CHARS)]
    rejected: list[str] = []
    written = 0
    if isinstance(files, list):
        for item in files:
            if written >= MAX_FILES:
                rejected.append("file limit reached")
                break
            if not isinstance(item, dict):
                rejected.append("file entry was not an object")
                continue
            path = item.get("path")
            content = item.get("content")
            if not isinstance(path, str) or not isinstance(content, str):
                rejected.append("file entry needs a path and text content")
                continue
            error = write_workspace_file(workspace, path, _sanitize(content, api_key))
            if error:
                rejected.append(f"{path}: {error}")
                continue
            written += 1
    if rejected:
        notes.append("Some files were not written:\n" + "\n".join(f"- {item}" for item in rejected))
    (output / "codex-final-message.md").write_text("\n\n".join(notes).strip() + "\n", encoding="utf-8")
    body = _cap(_sanitize(pr_body, api_key), MAX_TEXT_CHARS).strip()
    if body:
        (output / "sre-pr-body.md").write_text(body + "\n", encoding="utf-8")
    routing = _cap(_sanitize(routing_metadata_yaml, api_key), MAX_TEXT_CHARS).strip()
    if routing:
        (output / "sre-routing-metadata.yaml").write_text(routing + "\n", encoding="utf-8")


def list_workspace(workspace: Path, relative: str) -> str:
    try:
        target = resolve_inside(workspace, relative)
    except PathRejected as exc:
        return exc.reason
    if not target.is_dir():
        return "directory not found"
    names: list[str] = []
    for child in sorted(target.iterdir(), key=lambda item: item.name):
        if child.name in SKIP_DIRS or _secret_name(child.name):
            continue
        names.append(f"{child.name}/" if child.is_dir() else child.name)
        if len(names) >= MAX_LIST:
            break
    return "\n".join(names) if names else "empty directory"


def read_workspace_file(workspace: Path, relative: str) -> str:
    try:
        target = resolve_inside(workspace, relative)
    except PathRejected as exc:
        return exc.reason
    if _secret_name(target.name):
        return "path is not allowed"
    if not target.is_file():
        return "file not found"
    if target.stat().st_size > MAX_READ_CHARS * 4:
        return "file is too large"
    try:
        text = target.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return "file is not readable text"
    if "\0" in text:
        return "binary file skipped"
    if len(text) > MAX_READ_CHARS:
        return text[:MAX_READ_CHARS] + "\n[truncated]"
    return text


def search_workspace(workspace: Path, query: str) -> str:
    if not query.strip():
        return "search query is empty"
    if len(query) > 200:
        return "search query is too long"
    root = workspace.resolve()
    matches: list[str] = []
    for dirpath, dirnames, filenames in os.walk(workspace):
        dirnames[:] = [name for name in dirnames if name not in SKIP_DIRS and not name.startswith(".env")]
        for filename in filenames:
            if _secret_name(filename):
                continue
            path = Path(dirpath) / filename
            try:
                resolved = path.resolve()
            except OSError:
                continue
            if resolved != root and root not in resolved.parents:
                continue
            try:
                if resolved.stat().st_size > MAX_SEARCH_FILE_BYTES:
                    continue
                text = resolved.read_text(encoding="utf-8")
            except (OSError, UnicodeError):
                continue
            for number, line in enumerate(text.splitlines(), start=1):
                if query not in line:
                    continue
                matches.append(f"{resolved.relative_to(root)}:{number}:{line[:200]}")
                if len(matches) >= MAX_SEARCH_MATCHES:
                    return "\n".join(matches)
    return "\n".join(matches) if matches else "no matches"


def write_workspace_file(workspace: Path, relative: str, content: str) -> str | None:
    if len(content) > MAX_FILE_CHARS:
        return "file content is too large"
    try:
        target = resolve_inside(workspace, relative)
    except PathRejected as exc:
        return exc.reason
    if target == workspace.resolve() or _secret_name(target.name):
        return "path is not allowed"
    if target.exists() and not target.is_file():
        return "path is not allowed"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    return None


def resolve_inside(workspace: Path, relative: str) -> Path:
    if relative in ("", "."):
        return workspace.resolve()
    if not isinstance(relative, str) or "\\" in relative or relative.startswith("/"):
        raise PathRejected("path is not allowed")
    parts = Path(relative).parts
    if not parts or any(
        part in ("", ".", "..") or part in SKIP_DIRS or part.startswith(".env") or "\x00" in part for part in parts
    ):
        raise PathRejected("path is not allowed")
    root = workspace.resolve()
    target = (root / relative).resolve()
    if target != root and root not in target.parents:
        raise PathRejected("path is not allowed")
    return target


def _secret_name(name: str) -> bool:
    lowered = name.lower()
    return (
        lowered in {".env", "secrets.yaml", "service-secrets.yaml", "id_rsa", "id_ed25519"}
        or lowered.startswith(".env")
        or lowered.endswith((".pem", ".key"))
    )


def _text_field(action: Mapping[str, Any], name: str) -> str:
    value = action.get(name, "")
    return value if isinstance(value, str) else ""


def _redact(text: str, secret: str) -> str:
    if secret and secret in text:
        return text.replace(secret, "[redacted]")
    return text


def _sanitize(text: str, secret: str) -> str:
    return redact_presigned_urls(_redact(text, secret))


def _cap(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + "\n[truncated]"


if __name__ == "__main__":
    raise SystemExit(main())
