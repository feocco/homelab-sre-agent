"""Provider adapter for investigation model calls.

Environment selects the provider, model, and the name of the variable that
holds the API key. Key values stay in that environment variable.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from collections.abc import Mapping, MutableMapping
from dataclasses import dataclass
from typing import Any, Protocol

DEFAULT_PROVIDER = "xai"
DEFAULT_MODEL_NAME = "grok-4.7"
MODEL_TIMEOUT_SECONDS = 120
MAX_RESPONSE_BYTES = 2_000_000

PROVIDER_URLS = {
    "xai": "https://api.x.ai/v1",
    "openai": "https://api.openai.com/v1",
}
DEFAULT_KEY_NAMES = {
    "xai": "XAI_API_KEY",
    "openai": "OPENAI_API_KEY",
}
BLOCKED_KEY_NAMES = frozenset(
    {
        "PATH",
        "HOME",
        "SHELL",
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "SRE_GITHUB_TOKEN",
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "SRE_INCIDENT_TOKEN",
        "HOMELAB_FUNCTIONS_TOKEN",
        "GITHUB_APP_PRIVATE_KEY",
        "GITHUB_APP_PRIVATE_KEY_B64",
        "ACTIONS_RUNTIME_TOKEN",
    }
)
_ENV_NAME = re.compile(r"^[A-Z_][A-Z0-9_]*$")
_CARRIER_NAME = "SRE_MODEL_API_KEY"


class ModelConfigError(Exception):
    pass


class ModelProviderError(Exception):
    pass


class ChatProvider(Protocol):
    def complete(self, *, model: str, api_key: str, messages: list[dict[str, str]]) -> str: ...


@dataclass(frozen=True)
class ModelSettings:
    provider: str
    model_name: str
    api_key_name: str


def settings_from_env(env: Mapping[str, str]) -> ModelSettings:
    provider = (env.get("SRE_MODEL_PROVIDER") or DEFAULT_PROVIDER).strip().lower()
    model_name = (env.get("SRE_MODEL_NAME") or DEFAULT_MODEL_NAME).strip()
    if provider not in PROVIDER_URLS:
        raise ModelConfigError(f"unsupported model provider: {provider}")
    if not model_name:
        raise ModelConfigError("SRE_MODEL_NAME is empty")
    key_name = (env.get("SRE_MODEL_API_KEY_NAME") or DEFAULT_KEY_NAMES[provider]).strip()
    if _ENV_NAME.fullmatch(key_name) is None or key_name in BLOCKED_KEY_NAMES or key_name == _CARRIER_NAME:
        raise ModelConfigError("SRE_MODEL_API_KEY_NAME must name the model API key variable")
    return ModelSettings(provider=provider, model_name=model_name, api_key_name=key_name)


def load_api_key(settings: ModelSettings, env: MutableMapping[str, str]) -> str:
    named = env.get(settings.api_key_name, "")
    if named.strip():
        env.pop(_CARRIER_NAME, None)
        return named
    carrier = env.pop(_CARRIER_NAME, "")
    if carrier.strip():
        return carrier
    raise ModelConfigError(f"model API key is not set in {settings.api_key_name}")


class OpenAICompatibleProvider:
    def __init__(self, base_url: str, transport=None) -> None:
        if not base_url.startswith("https://"):
            raise ModelConfigError("model provider URL must be https")
        self.base_url = base_url.rstrip("/")
        self._transport = transport or urllib_transport

    def complete(self, *, model: str, api_key: str, messages: list[dict[str, str]]) -> str:
        url = f"{self.base_url}/chat/completions"
        body = {"model": model, "messages": messages}
        headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}
        try:
            payload = self._transport(url, headers, body)
        except ModelProviderError:
            raise
        except Exception:
            raise ModelProviderError("model request failed") from None
        return message_text(payload)


def provider_for(name: str, transport=None) -> OpenAICompatibleProvider:
    base_url = PROVIDER_URLS.get(name)
    if base_url is None:
        raise ModelConfigError(f"unsupported model provider: {name}")
    return OpenAICompatibleProvider(base_url, transport=transport)


class _RejectRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ModelProviderError("redirects are not allowed")


def urllib_transport(url: str, headers: dict[str, str], body: dict[str, Any]) -> dict[str, Any]:
    opener = urllib.request.build_opener(_RejectRedirects)
    request = urllib.request.Request(url, data=json.dumps(body).encode("utf-8"), headers=headers, method="POST")
    try:
        with opener.open(request, timeout=MODEL_TIMEOUT_SECONDS) as response:
            raw = response.read(MAX_RESPONSE_BYTES + 1)
    except ModelProviderError:
        raise
    except urllib.error.HTTPError as exc:
        raise ModelProviderError(f"model request failed with status {exc.code}") from None
    except Exception:
        raise ModelProviderError("model request failed") from None
    if len(raw) > MAX_RESPONSE_BYTES:
        raise ModelProviderError("model response is too large")
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError):
        raise ModelProviderError("model response was not JSON") from None
    if not isinstance(parsed, dict):
        raise ModelProviderError("model response was not JSON")
    return parsed


def message_text(payload: Mapping[str, Any]) -> str:
    choices = payload.get("choices")
    if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
        raise ModelProviderError("model response did not include a message")
    message = choices[0].get("message")
    if not isinstance(message, dict):
        raise ModelProviderError("model response did not include a message")
    content = message.get("content")
    if isinstance(content, str) and content.strip():
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict) and isinstance(item.get("text"), str):
                parts.append(item["text"])
        text = "".join(parts)
        if text.strip():
            return text
    raise ModelProviderError("model response did not include a message")
