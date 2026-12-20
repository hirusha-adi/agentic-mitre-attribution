"""Stateless OpenAI-compatible structured chat completions."""

import json
from dataclasses import dataclass, field

import requests

DEFAULT_MODEL = "qwen3.5:9b"
DEFAULT_BASE_URL = "http://127.0.0.1:11434/v1"


@dataclass(frozen=True)
class ChatModel:
    model: str = DEFAULT_MODEL
    base_url: str = DEFAULT_BASE_URL
    api_key: str | None = field(default=None, repr=False)
    reasoning_effort: str | None = None

    def complete(self, system: str, data: dict, schema: dict) -> str:
        # Never replay earlier alerts or model replies. Only this request's data is in scope.
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": json.dumps(data, ensure_ascii=False, allow_nan=False)},
            ],
            "temperature": 0,
            "response_format": {
                "type": "json_schema",
                "json_schema": {"name": schema["title"], "strict": True, "schema": schema},
            },
        }
        if self.reasoning_effort:
            payload["reasoning_effort"] = self.reasoning_effort
        elif self.model == DEFAULT_MODEL and self.base_url.rstrip("/") == DEFAULT_BASE_URL:
            # Qwen's default thinking can exhaust the request timeout before returning JSON.
            payload["reasoning_effort"] = "none"
        headers = {"Authorization": f"Bearer {self.api_key}"} if self.api_key else {}
        try:
            response = requests.post(
                self.base_url.rstrip("/") + "/chat/completions",
                json=payload,
                headers=headers,
                timeout=(10, 600),
                allow_redirects=False,
            )
            response.raise_for_status()
        except requests.RequestException as exc:
            status = (
                f"HTTP {exc.response.status_code}"
                if exc.response is not None
                else type(exc).__name__
            )
            raise RuntimeError(
                f"Chat request failed ({status}). Check the server, model and JSON schema support."
            ) from exc

        try:
            choice = response.json()["choices"][0]
            content = choice["message"]["content"]
            if choice.get("finish_reason") != "stop" or not isinstance(content, str):
                raise RuntimeError(
                    "Chat completion was refused or cut short. Check model context size."
                )
            return content
        except (KeyError, IndexError, TypeError, ValueError) as exc:
            raise RuntimeError("Invalid chat completion envelope from the model server.") from exc
