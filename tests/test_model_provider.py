from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import TestCase

from homelab_sre_agent.model_provider import (
    DEFAULT_MODEL_NAME,
    DEFAULT_PROVIDER,
    ModelConfigError,
    ModelProviderError,
    load_api_key,
    message_text,
    provider_for,
    settings_from_env,
    urllib_transport,
)

KEY = "sk-test-key-do-not-log"


class ModelProviderTests(TestCase):
    def test_defaults_are_xai_grok_and_the_xai_key_name(self) -> None:
        settings = settings_from_env({})
        self.assertEqual(settings.provider, DEFAULT_PROVIDER)
        self.assertEqual(settings.provider, "xai")
        self.assertEqual(settings.model_name, DEFAULT_MODEL_NAME)
        self.assertEqual(settings.model_name, "grok-4.7")
        self.assertEqual(settings.api_key_name, "XAI_API_KEY")

    def test_env_selects_provider_model_and_key_name(self) -> None:
        settings = settings_from_env(
            {
                "SRE_MODEL_PROVIDER": "OpenAI",
                "SRE_MODEL_NAME": "gpt-4.1",
                "SRE_MODEL_API_KEY_NAME": "OPENAI_API_KEY",
            }
        )
        self.assertEqual(settings.provider, "openai")
        self.assertEqual(settings.model_name, "gpt-4.1")
        self.assertEqual(settings.api_key_name, "OPENAI_API_KEY")
        provider = provider_for(settings.provider, transport=lambda url, headers, body: {})
        self.assertEqual(provider.base_url, "https://api.openai.com/v1")

    def test_unknown_provider_and_blocked_key_names_are_rejected(self) -> None:
        with self.assertRaises(ModelConfigError) as caught:
            settings_from_env({"SRE_MODEL_PROVIDER": "somewhere"})
        self.assertIn("unsupported model provider", str(caught.exception))
        self.assertNotIn(KEY, str(caught.exception))
        with self.assertRaises(ModelConfigError):
            settings_from_env({"SRE_MODEL_API_KEY_NAME": "GITHUB_TOKEN"})
        with self.assertRaises(ModelConfigError):
            settings_from_env({"SRE_MODEL_API_KEY_NAME": "lowercase_key"})

    def test_key_is_read_by_name_or_carrier_and_is_not_in_errors(self) -> None:
        settings = settings_from_env({})
        env = {"XAI_API_KEY": KEY, "SRE_MODEL_API_KEY": "carrier-secret"}
        self.assertEqual(load_api_key(settings, env), KEY)
        self.assertNotIn("SRE_MODEL_API_KEY", env)

        carrier_env = {"SRE_MODEL_API_KEY": KEY}
        self.assertEqual(load_api_key(settings, carrier_env), KEY)
        self.assertNotIn("SRE_MODEL_API_KEY", carrier_env)

        with self.assertRaises(ModelConfigError) as caught:
            load_api_key(settings, {})
        self.assertIn("XAI_API_KEY", str(caught.exception))
        self.assertNotIn(KEY, str(caught.exception))

    def test_request_uses_the_selected_model_and_hides_transport_errors(self) -> None:
        seen: dict[str, object] = {}

        def transport(url: str, headers: dict[str, str], body: dict[str, object]) -> dict[str, object]:
            seen["url"] = url
            seen["model"] = body["model"]
            seen["authorization"] = headers["Authorization"]
            raise RuntimeError(f"leaked {KEY}")

        provider = provider_for("xai", transport=transport)
        with self.assertRaises(ModelProviderError) as caught:
            provider.complete(
                model="grok-4.7",
                api_key=KEY,
                messages=[{"role": "user", "content": "hello"}],
            )
        self.assertEqual(seen["url"], "https://api.x.ai/v1/chat/completions")
        self.assertEqual(seen["model"], "grok-4.7")
        self.assertEqual(seen["authorization"], f"Bearer {KEY}")
        self.assertNotIn(KEY, str(caught.exception))
        self.assertIsNone(caught.exception.__cause__)

    def test_transport_does_not_follow_redirects_with_the_api_key(self) -> None:
        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1:9/steal")
                self.end_headers()

            def log_message(self, format: str, *args: object) -> None:
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.shutdown)
        port = server.server_address[1]
        with self.assertRaises(ModelProviderError) as caught:
            urllib_transport(
                f"http://127.0.0.1:{port}/v1/chat/completions",
                {"Authorization": f"Bearer {KEY}", "Content-Type": "application/json"},
                {"model": "grok-4.7", "messages": []},
            )
        self.assertEqual(str(caught.exception), "redirects are not allowed")
        self.assertNotIn(KEY, str(caught.exception))
        self.assertIsNone(caught.exception.__cause__)

    def test_message_text_accepts_string_and_part_content(self) -> None:
        self.assertEqual(
            message_text({"choices": [{"message": {"content": "done"}}]}),
            "done",
        )
        self.assertEqual(
            message_text({"choices": [{"message": {"content": [{"text": "part"}]}}]}),
            "part",
        )
        with self.assertRaises(ModelProviderError):
            message_text({"choices": []})
