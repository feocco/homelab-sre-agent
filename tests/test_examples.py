from __future__ import annotations

from pathlib import Path
from unittest import TestCase

ROOT = Path(__file__).resolve().parents[1]
INVESTIGATE_EXAMPLE = ROOT / "examples" / "homelab-sre-investigate.yml"
CODEX_WORKFLOW = ROOT / ".github" / "workflows" / "homelab-sre-codex.yml"


class InvestigateExampleTests(TestCase):
    def test_caller_pins_a_workflow_ref_other_than_main(self) -> None:
        uses_lines = [
            line.strip()
            for line in INVESTIGATE_EXAMPLE.read_text(encoding="utf-8").splitlines()
            if line.strip().startswith("uses:")
        ]
        self.assertEqual(len(uses_lines), 1)
        ref = uses_lines[0].split("@", 1)[1]
        self.assertNotEqual(ref, "main")
        self.assertNotIn("@main", uses_lines[0])
        workflow = CODEX_WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("diagnostic_url:", workflow)
        example = INVESTIGATE_EXAMPLE.read_text(encoding="utf-8")
        self.assertIn("model-api-key:", example)
        self.assertIn("grok-4.7", example)
        self.assertNotIn("openai-api-key:", example)
        self.assertNotIn("gpt-5.5", example)
