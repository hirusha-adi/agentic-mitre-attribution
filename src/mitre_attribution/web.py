"""Loopback web UI for stateless, streaming ATT&CK attribution."""

import argparse
import json
import os
import sqlite3
from collections.abc import Iterator
from contextlib import suppress
from pathlib import Path
from queue import Empty, Queue
from threading import Event, Thread
from typing import Literal
from urllib.parse import urlsplit

import requests
from flask import Flask, Response, request
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from .agent import DEFAULT_TARGET, MAX_TARGET, Attributor
from .catalog import CatalogError, load_catalog
from .history import History
from .llm import DEFAULT_BASE_URL, DEFAULT_MODEL, ChatModel


def _default_url() -> str:
    return os.getenv("MITRE_BASE_URL", DEFAULT_BASE_URL).rstrip("/")


class Settings(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, validate_default=True, str_strip_whitespace=True
    )

    model: str = Field(
        default_factory=lambda: os.getenv("MITRE_MODEL", DEFAULT_MODEL), min_length=1
    )
    base_url: str = Field(default_factory=_default_url)
    api_key: str | None = Field(default=None, repr=False)
    reasoning_effort: str | None = None
    include_description: bool = True
    stream_model: bool = False
    technique_target: int = Field(default=DEFAULT_TARGET, ge=0, le=MAX_TARGET)
    save_history: bool = False
    catalog_mode: Literal["auto", "offline", "refresh", "file"] = "auto"
    catalog_path: str | None = None

    @field_validator("base_url")
    @classmethod
    def endpoint(cls, url: str) -> str:
        parsed = urlsplit(url)
        if (
            parsed.scheme not in ("http", "https")
            or not parsed.hostname
            or parsed.username is not None
            or parsed.query
            or parsed.fragment
            or "\\" in url
            or any(c.isspace() for c in url)
        ):
            raise ValueError("Expected an HTTP(S) endpoint without credentials.")
        return url.rstrip("/")

    @property
    def key(self) -> str | None:
        # An explicitly changed endpoint must never receive the server's saved credential.
        if not self.api_key and self.base_url == _default_url():
            return os.getenv("MITRE_API_KEY") or None
        return self.api_key or None


def _models(settings: Settings) -> list[str]:
    headers = {"Authorization": f"Bearer {settings.key}"} if settings.key else {}
    response = requests.get(
        f"{settings.base_url}/models", headers=headers, timeout=(3, 5), allow_redirects=False
    )
    response.raise_for_status()
    data = response.json()["data"]
    if not isinstance(data, list):
        raise TypeError("Invalid model list")
    return [m["id"] for m in data if isinstance(m, dict) and isinstance(m.get("id"), str)]


class _Disconnected(Exception):
    pass


class HistoryQuery(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    query: str = ""
    offset: int = Field(default=0, ge=0, le=2**63 - 1)
    limit: int = Field(default=20, ge=1, le=100)


_STORAGE_ERRORS = (OSError, sqlite3.Error, ValueError)
_HISTORY_WARNING = json.dumps({"type": "history_warning"}) + "\n"


def _stream(alerts: list, settings: Settings, history: History) -> Iterator[str]:
    # A synchronous model call may take minutes. Stream progress from its worker and
    # periodically write a blank line so a disconnected browser stops further calls.
    events = Queue()
    disconnected = Event()

    def run():
        index = None

        def error(detail: str):
            events.put({"type": "error", "index": index, "detail": detail})

        def emit(kind: str, **fields: str):
            if disconnected.is_set():
                raise _Disconnected
            events.put({"type": kind, "index": index, **fields})

        def progress(stage: str, detail: str):
            emit("progress", stage=stage, detail=detail)

        def model_delta(channel: str, text: str):
            # The preceding progress event identifies the call, including correction attempts.
            emit("model_delta", channel=channel, text=text)

        try:
            mode = settings.catalog_mode
            progress(
                "catalog",
                "Refreshing Enterprise ATT&CK"
                if mode == "refresh"
                else "Loading Enterprise ATT&CK",
            )
            catalog = load_catalog(
                Path(settings.catalog_path).expanduser() if mode == "file" else None,
                offline=mode == "offline",
                refresh=mode == "refresh",
            )
            progress("catalog", f"{len(catalog)} active Enterprise techniques loaded")
            model = ChatModel(
                model=settings.model,
                base_url=settings.base_url,
                api_key=settings.key,
                reasoning_effort=settings.reasoning_effort or None,
                on_delta=model_delta if settings.stream_model else None,
            )
            agent = Attributor(
                catalog, model, progress=progress, technique_target=settings.technique_target
            )
            for index, alert in enumerate(alerts):
                progress("start", f"Alert {index + 1} of {len(alerts)}")
                try:
                    result = agent.enrich(alert, include_description=settings.include_description)
                except _Disconnected:
                    raise
                except (TypeError, ValueError):
                    error("Expected a JSON object without a pre-existing mitre_attack field.")
                except Exception:  # noqa: BLE001 — isolate per-alert failures and redact model data.
                    error("Attribution failed. Check the model, endpoint and JSON schema support.")
                else:
                    events.put({"type": "result", "index": index, "result": result})
        except _Disconnected:
            pass
        except (CatalogError, OSError):
            error(
                "Could not load Enterprise ATT&CK. Check the catalog source or refresh the cache."
            )
        except Exception:  # noqa: BLE001 — never expose file paths or server errors to the browser.
            error("Analysis interrupted by a server error.")
        finally:
            events.put({"type": "done"})

    # History is a web-only observer. A storage failure must not lose live results
    # or cause a second model request. Save each outcome before sending it.
    run_id = None
    if settings.save_history:
        try:
            run_id = history.start(alerts, settings.model, settings.technique_target)
        except _STORAGE_ERRORS:
            yield _HISTORY_WARNING
    failures = 0
    problem = None
    Thread(target=run, daemon=True).start()
    try:
        while True:
            try:
                event = events.get(timeout=1)
            except Empty:
                yield "\n"
                continue
            if run_id:
                try:
                    if event.get("stage") == "catalog":
                        event["run_id"] = run_id
                    elif event["type"] == "result":
                        history.record(run_id, event["index"], result=event["result"])
                    elif event["type"] == "error":
                        if event["index"] is None:
                            problem = event["detail"]
                        else:
                            failures += 1
                            history.record(run_id, event["index"], error=event["detail"])
                    elif event["type"] == "done":
                        status = "partial" if failures else "completed"
                        if problem or failures == len(alerts):
                            status = "failed"
                        history.finish(run_id, status, problem)
                        run_id = None
                except _STORAGE_ERRORS:
                    run_id = None
                    yield _HISTORY_WARNING
            yield json.dumps(event, allow_nan=False) + "\n"
            if event["type"] == "done":
                break
    finally:
        disconnected.set()
        if run_id:
            with suppress(*_STORAGE_ERRORS):
                history.finish(run_id, "stopped")


def create_app(history_path: Path | None = None) -> Flask:
    app = Flask(__name__)
    history = History(history_path)
    app.config["TRUSTED_HOSTS"] = ["127.0.0.1", "localhost"]

    @app.before_request
    def local_only():
        if not request.path.startswith("/api/"):
            return None
        if request.method == "DELETE" and request.headers.get("X-History-Action") != "delete":
            return {"error": "Missing history deletion header."}, 403
        origin = request.headers.get("Origin")
        if (origin is not None and origin != request.host_url.rstrip("/")) or request.headers.get(
            "Sec-Fetch-Site"
        ) not in (None, "none", "same-origin"):
            return {"error": "Only same-origin requests to this local UI are allowed."}, 403

    @app.after_request
    def headers(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
            "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
        )
        return response

    @app.errorhandler(ValidationError)
    def invalid_settings(_exc):
        return {"error": "Check the model, HTTP(S) API base URL and catalog settings."}, 400

    @app.get("/")
    def index():
        return app.send_static_file("index.html")

    @app.post("/api/history/search")
    def search_history():
        try:
            query = HistoryQuery.model_validate(request.get_json(silent=True))
        except ValidationError:
            return {"error": "Invalid history search or page."}, 400
        try:
            return history.list(**query.model_dump())
        except _STORAGE_ERRORS:
            return {"error": "Could not read local history."}, 503

    @app.get("/api/history/<run_id>")
    @app.delete("/api/history/<run_id>")
    @app.delete("/api/history")
    def saved_run(run_id=None):
        try:
            if run_id is None:
                history.clear()
                return {"deleted": True}
            if request.method == "DELETE":
                if history.delete(run_id):
                    return {"deleted": True}
            elif (saved := history.get(run_id)) is not None:
                # Preserve the original alert key order for export and reuse.
                return Response(json.dumps(saved, allow_nan=False), mimetype="application/json")
            return {"error": "This run is no longer in history."}, 404
        except _STORAGE_ERRORS:
            return {"error": "Could not access local history."}, 503

    @app.get("/api/config")
    @app.post("/api/models")
    def models():
        config = request.method == "GET"
        settings = Settings() if config else Settings.model_validate(request.get_json(silent=True))
        try:
            names = _models(settings)
        except (requests.RequestException, KeyError, TypeError, ValueError):
            if not config:
                return {"error": "Could not list models. Check the endpoint and API key."}, 502
            names = None
        if config:
            return {
                "model": settings.model,
                "base_url": settings.base_url,
                "has_api_key": bool(settings.key),
                "models": names or [],
                "connected": names is not None,
            }
        return {"models": names}

    @app.post("/api/catalog")
    def refresh():
        try:
            return {"count": len(load_catalog(refresh=True))}
        except (CatalogError, OSError):
            return {"error": "Could not refresh Enterprise ATT&CK. Check network access."}, 502

    @app.post("/api/analyze")
    def analyze():
        body = request.get_json(silent=True)
        if (
            not isinstance(body, dict)
            or not isinstance(body.get("alerts"), list)
            or not body["alerts"]
        ):
            return {"error": "Provide at least one alert."}, 400
        settings = Settings.model_validate(body.get("settings", {}))
        if settings.catalog_mode == "file" and not settings.catalog_path:
            return {"error": "Enter a local Enterprise ATT&CK JSON file path."}, 400
        return Response(
            _stream(body["alerts"], settings, history),
            mimetype="application/x-ndjson",
            headers={"X-Accel-Buffering": "no"},
        )

    return app


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8741)
    args = parser.parse_args()
    create_app().run(host="127.0.0.1", port=args.port, debug=False, load_dotenv=False)


if __name__ == "__main__":
    main()
