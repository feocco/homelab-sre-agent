from __future__ import annotations

import re
from pathlib import Path
from unittest import TestCase

import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
PINNED_ACTION = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*@[0-9a-f]{40} # v\d+\.\d+\.\d+$")


def triggers(document: dict) -> dict:
    # PyYAML treats the bare key `on` as boolean true.
    value = document.get("on", document.get(True))
    if not isinstance(value, dict):
        raise AssertionError("workflow is missing its trigger map")
    return value


class WorkflowTests(TestCase):
    def test_third_party_actions_are_pinned_to_a_full_sha(self) -> None:
        for path in sorted(WORKFLOWS.glob("*.yml")):
            for line in path.read_text(encoding="utf-8").splitlines():
                if "uses:" not in line:
                    continue
                uses = line.split("uses:", 1)[1].strip()
                if uses.startswith("./"):
                    self.assertNotIn("@", uses, path.name)
                    continue
                self.assertRegex(uses, PINNED_ACTION, f"{path.name}: {uses}")

    def test_pytest_runs_on_pull_request(self) -> None:
        document = yaml.safe_load((WORKFLOWS / "tests.yml").read_text(encoding="utf-8"))
        self.assertIn("pull_request", triggers(document))
        self.assertIn("push", triggers(document))
        self.assertIn("workflow_call", triggers(document))
        text = (WORKFLOWS / "tests.yml").read_text(encoding="utf-8")
        self.assertIn("pytest", text)

    def test_latest_image_publish_requires_the_test_workflow(self) -> None:
        document = yaml.safe_load((WORKFLOWS / "container.yml").read_text(encoding="utf-8"))
        self.assertNotIn("push", triggers(document))
        self.assertEqual(triggers(document)["workflow_run"]["workflows"], ["Tests"])
        self.assertEqual(triggers(document)["workflow_run"]["types"], ["completed"])
        publish = document["jobs"]["publish"]
        self.assertIn("test-before-publish", publish["needs"])
        condition = publish["if"]
        self.assertIn("workflow_run.conclusion == 'success'", condition)
        self.assertIn("workflow_run.event == 'push'", condition)
        self.assertIn("workflow_run.head_branch == 'main'", condition)
        self.assertIn("needs.test-before-publish.result == 'success'", condition)
        text = (WORKFLOWS / "container.yml").read_text(encoding="utf-8")
        self.assertIn(":latest", text)

    def test_investigation_does_not_curl_a_caller_supplied_url_or_pin_gpt(self) -> None:
        text = (WORKFLOWS / "homelab-sre-codex.yml").read_text(encoding="utf-8")
        self.assertNotIn("curl ", text)
        self.assertNotIn("gpt-5.5", text)
        self.assertNotIn("openai/codex-action", text)
        self.assertIn("default: grok-4.7", text)
        self.assertIn("default: xai", text)
        self.assertIn("default: XAI_API_KEY", text)
        self.assertIn("model-api-key:", text)
        self.assertIn("homelab_sre_agent.investigate", text)
        self.assertIn("job.workflow_sha", text)
