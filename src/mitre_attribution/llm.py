"""Stateless OpenAI-compatible structured chat completions."""

import json
from collections.abc import Callable
from contextlib import closing
from dataclasses import dataclass, field

import requests

DEFAULT_MODEL = "qwen3.5:9b"
DEFAULT_BASE_URL = "http://127.0.0.1:11434/v1"
_CUT_SHORT = "Chat completion was refused or cut short. Check model context size."
_Delta = Callable[[str, str], None]


def _emit(message: dict, on_delta: _Delta) -> str:
    """Keep optional provider commentary out of the structured response."""
    reasoning = message.get("reasoning") or message.get("reasoning_content")
    if isinstance(reasoning, str) and reasoning:
        on_delta("reasoning", reasoning)
    content = message.get("content")
    if content is None:
        return ""
    if not isinstance(content, str):
        raise TypeError
    if content:
        on_delta("content", content)
    return content


def _stream_content(response: requests.Response, on_delta: _Delta) -> str:
    parts = []
    # OpenAI sends one JSON object per SSE data line. Read through each newline
    # promptly, even when the provider sends small, infrequent tokens.
    for line in response.iter_lines(chunk_size=1):
        if not line.startswith(b"data:"):
            continue
        data = line[5:].strip()
        if data == b"[DONE]":
            break
        event = json.loads(data)
        if "error" in event:
            raise ValueError
        choices = event["choices"]
        if choices == []:  # Usage metadata
            continue
        choice = choices[0]
        if choice.get("index", 0) != 0:
            continue
        text = _emit(choice["delta"], on_delta)
        if text:
            parts.append(text)
        finish = choice.get("finish_reason")
        if finish is not None:
            if finish == "stop" and parts:
                return "".join(parts)
            break
    raise RuntimeError(_CUT_SHORT)


@dataclass(frozen=True)
class ChatModel:
    model: str = DEFAULT_MODEL
    base_url: str = DEFAULT_BASE_URL
    api_key: str | None = field(default=None, repr=False)
    reasoning_effort: str | None = None
    on_delta: _Delta | None = field(default=None, repr=False)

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
        if self.on_delta is not None:
            payload["stream"] = True
        headers = {"Authorization": f"Bearer {self.api_key}"} if self.api_key else {}
        try:
            response = requests.post(
                self.base_url.rstrip("/") + "/chat/completions",
                json=payload,
                headers=headers,
                timeout=(10, 600),
                allow_redirects=False,
                stream=self.on_delta is not None,
            )
            with closing(response):
                response.raise_for_status()
                if self.on_delta is not None:
                    media_type = response.headers.get("Content-Type", "").split(";")[0]
                    if media_type.strip().lower() == "text/event-stream":
                        return _stream_content(response, self.on_delta)

                # Some compatible servers ignore the stream flag and send a single reply.
                choice = response.json()["choices"][0]
                message = choice["message"]
                content = message["content"]
                if choice.get("finish_reason") != "stop" or not isinstance(content, str):
                    raise RuntimeError(_CUT_SHORT)
                if self.on_delta is not None:
                    _emit(message, self.on_delta)
                return content
        except (AttributeError, KeyError, IndexError, TypeError, ValueError) as exc:
            raise RuntimeError("Invalid chat completion envelope from the model server.") from exc
        except requests.RequestException as exc:
            status = (
                f"HTTP {exc.response.status_code}"
                if exc.response is not None
                else type(exc).__name__
            )
            raise RuntimeError(
                f"Chat request failed ({status}). Check the server, model and JSON schema support."
            ) from exc
