from __future__ import annotations

import io
import json
from contextlib import redirect_stderr
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from homelab_sre_agent.investigate import main, read_workspace_file, search_workspace, write_workspace_file

KEY = "sk-test-key-do-not-log"


class ScriptedProvider:
    def __init__(self, replies: list[str]) -> None:
        self.replies = list(replies)
        self.calls: list[dict[str, object]] = []

    def complete(self, *, model: str, api_key: str, messages: list[dict[str, str]]) -> str:
        self.calls.append({"model": model, "api_key": api_key, "messages": messages})
        return self.replies.pop(0)


class InvestigateTests(TestCase):
    def test_done_action_writes_findings_without_the_key_or_rejected_url(self) -> None:
        with TemporaryDirectory() as raw:
            workspace = self._workspace(Path(raw))
            provider = ScriptedProvider(
                [
                    json.dumps(
                        {
                            "action": "done",
                            "findings": f"root cause is clear {KEY}",
                            "pr_body": "",
                            "routing_metadata_yaml": "source_issue_url: https://example.test/1\nservice: demo\n",
                            "files": [],
                        }
                    )
                ]
            )
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                code = main(env=self._env(), workspace=workspace, provider=provider)
            self.assertEqual(code, 0)
            findings = (workspace / "codex-output" / "codex-final-message.md").read_text(encoding="utf-8")
            context = (workspace / ".codex" / "homelab-sre-context.md").read_text(encoding="utf-8")
            self.assertIn("[redacted]", findings)
            self.assertNotIn(KEY, findings)
            self.assertIn("not allowlisted", context)
            self.assertNotIn("supersecretsignature", context)
            self.assertNotIn("evil.example", context)
            self.assertEqual(provider.calls[0]["model"], "grok-4.7")
            messages = provider.calls[0]["messages"]
            self.assertIsInstance(messages, list)
            assert isinstance(messages, list)
            rendered = "\n".join(message["content"] for message in messages)
            self.assertNotIn(KEY, rendered)
            self.assertNotIn("supersecretsignature", rendered)
            logged = stderr.getvalue()
            self.assertIn("key XAI_API_KEY", logged)
            self.assertNotIn(KEY, logged)
            self.assertNotIn("supersecretsignature", logged)
            routing = (workspace / "codex-output" / "sre-routing-metadata.yaml").read_text(encoding="utf-8")
            self.assertIn("source_issue_url", routing)

    def test_read_then_write_stays_inside_the_workspace(self) -> None:
        with TemporaryDirectory() as raw:
            workspace = self._workspace(Path(raw))
            (workspace / "app.py").write_text("value = 1\n", encoding="utf-8")
            provider = ScriptedProvider(
                [
                    json.dumps({"action": "read", "path": "app.py"}),
                    json.dumps(
                        {
                            "action": "done",
                            "findings": "updated the constant",
                            "pr_body": "## Issue\n\nRelated to the incident.\n",
                            "files": [{"path": "app.py", "content": "value = 2\n"}],
                        }
                    ),
                ]
            )
            self.assertEqual(main(env=self._env(), workspace=workspace, provider=provider), 0)
            self.assertEqual((workspace / "app.py").read_text(encoding="utf-8"), "value = 2\n")
            self.assertIn("Related to the incident.", (workspace / "codex-output" / "sre-pr-body.md").read_text())
            observation = provider.calls[1]["messages"]
            assert isinstance(observation, list)
            self.assertIn("value = 1", observation[-1]["content"])

    def test_path_traversal_secret_files_and_symlinks_are_rejected(self) -> None:
        with TemporaryDirectory() as raw:
            root = Path(raw)
            workspace = root / "repo"
            workspace.mkdir()
            outside = root / "outside"
            outside.mkdir()
            (workspace / ".env").write_text("TOKEN=secret\n", encoding="utf-8")
            (workspace / "app.py").write_text("# TOKEN in source\n", encoding="utf-8")
            (workspace / "escape").symlink_to(outside)
            self.assertEqual(read_workspace_file(workspace, ".env"), "path is not allowed")
            self.assertEqual(read_workspace_file(workspace, "../outside/x"), "path is not allowed")
            self.assertEqual(write_workspace_file(workspace, "escape/pwned.txt", "nope"), "path is not allowed")
            self.assertFalse((outside / "pwned.txt").exists())
            self.assertEqual(write_workspace_file(workspace, "/tmp/pwned.txt", "nope"), "path is not allowed")
            matches = search_workspace(workspace, "TOKEN")
            self.assertIn("app.py", matches)
            self.assertNotIn("TOKEN=secret", matches)

    def _workspace(self, root: Path) -> Path:
        workspace = root / "repo"
        (workspace / ".codex").mkdir(parents=True)
        (workspace / ".codex" / "homelab-sre-context.md").write_text("# Homelab SRE Context\n", encoding="utf-8")
        return workspace

    def _env(self) -> dict[str, str]:
        return {
            "SRE_MODEL_API_KEY": KEY,
            "DIAGNOSTIC_URL": "https://evil.example/object?X-Amz-Signature=supersecretsignature",
        }
