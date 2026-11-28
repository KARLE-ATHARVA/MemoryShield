"""Local Ollama LLM client for IBM Granite integration.

This module handles all transport to the Ollama HTTP API.
Application logic and trust decisions live elsewhere.

Design principles:
- No hardcoded secrets or API keys.
- Configurable base URL and model name.
- Explicit timeouts; no silent hangs.
- Structured error types for clean caller handling.
- No paid-cloud fallback.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass

import httpx

logger = logging.getLogger(__name__)

OLLAMA_DEFAULT_URL = "http://localhost:11434"
OLLAMA_DEFAULT_MODEL = "granite4:micro"
OLLAMA_DEFAULT_TIMEOUT = 120.0  # seconds


class OllamaUnavailableError(Exception):
    """Raised when the Ollama service cannot be reached."""


class OllamaInferenceError(Exception):
    """Raised when a model request returns an error response."""


class OllamaResponseError(Exception):
    """Raised when the model response cannot be interpreted."""


@dataclass(frozen=True)
class OllamaConfig:
    base_url: str = OLLAMA_DEFAULT_URL
    model: str = OLLAMA_DEFAULT_MODEL
    timeout: float = OLLAMA_DEFAULT_TIMEOUT


class OllamaClient:
    """Thin synchronous client for the Ollama /api/chat endpoint.

    Instantiate once per request or share across a session;
    it holds no mutable state.
    """

    def __init__(self, config: OllamaConfig | None = None) -> None:
        self._config = config or OllamaConfig()

    @property
    def model(self) -> str:
        return self._config.model

    def chat(
        self,
        messages: list[dict[str, str]],
        format: str | None = None,
    ) -> str:
        """Send a chat request and return the assistant message content.

        Parameters
        ----------
        messages:
            OpenAI-compatible message list, e.g.
            [{"role": "user", "content": "..."}]
        format:
            Optional response format hint, e.g. ``"json"``.

        Raises
        ------
        OllamaUnavailableError
            If the service is not reachable.
        OllamaInferenceError
            If the model returns an error status.
        OllamaResponseError
            If the response cannot be parsed.
        """
        payload: dict = {
            "model": self._config.model,
            "messages": messages,
            "stream": False,
        }
        if format is not None:
            payload["format"] = format

        try:
            response = httpx.post(
                f"{self._config.base_url}/api/chat",
                json=payload,
                timeout=self._config.timeout,
            )
        except (httpx.ConnectError, httpx.TimeoutException) as exc:
            raise OllamaUnavailableError(
                f"Ollama service unreachable at {self._config.base_url}: {exc}"
            ) from exc

        if response.status_code != 200:
            raise OllamaInferenceError(
                f"Ollama returned HTTP {response.status_code}: {response.text[:200]}"
            )

        try:
            data = response.json()
            content: str = data["message"]["content"]
        except (KeyError, json.JSONDecodeError, ValueError) as exc:
            raise OllamaResponseError(
                f"Unexpected Ollama response format: {exc}"
            ) from exc

        return content
