import json
from threading import Event
from unittest.mock import Mock

import pytest
import requests

from mitre_attribution import web
from mitre_attribution.catalog import Technique


@pytest.fixture
def client(monkeypatch):
    for env in ["MITRE_BASE_URL", "MITRE_API_KEY", "MITRE_MODEL"]:
        monkeypatch.delenv(env, raising=False)
    monkeypatch.setattr(
        web,
        "load_catalog",
        Mock(
            return_value={
                "T1057": Technique("T1057", "Process Discovery", "List running processes.")
            }
        ),
    )
    monkeypatch.setattr(web.requests, "get", Mock())
    monkeypatch.setattr(web.requests, "post", Mock())
    app = web.create_app()
    app.testing = True
    return app.test_client()


def events(response):
    assert response.status_code == 200
    assert response.mimetype == "application/x-ndjson"
    assert response.headers["Cache-Control"] == "no-store"
    return [json.loads(line) for line in response.data.splitlines() if line.strip()]


def test_models_use_env_key_only_for_configured_endpoint(client, monkeypatch):
    monkeypatch.setenv("MITRE_BASE_URL", "https://configured.example/v1/")
    monkeypatch.setenv("MITRE_MODEL", "local-llm")
    monkeypatch.setenv("MITRE_API_KEY", "secret")
    get = web.requests.get
    get.return_value.json.return_value = {"data": [{"id": "local-llm"}, {"id": "coder"}]}
    config = client.get("/api/config")
    assert config.json == {
        "model": "local-llm",
        "models": ["local-llm", "coder"],
        "has_api_key": True,
        "base_url": "https://configured.example/v1",
        "connected": True,
    }
    assert get.call_args.args[0] == "https://configured.example/v1/models"
    assert get.call_args.kwargs["headers"] == {"Authorization": "Bearer secret"}
    assert not get.call_args.kwargs["allow_redirects"]
    settings = {"base_url": "http://localhost:5555/v1"}
    assert client.post("/api/models", json=settings).json == {"models": ["local-llm", "coder"]}
    assert get.call_args.kwargs["headers"] == {}
    assert web.Settings(**settings).key is None
    client.post("/api/models", json={**settings, "api_key": "override"})
    assert get.call_args.kwargs["headers"] == {"Authorization": "Bearer override"}


def test_disconnected_configuration_remains_editable(client):
    web.requests.get.side_effect = requests.ConnectionError("private address")
    config = client.get("/api/config")
    assert config.status_code == 200
    assert not config.json["connected"] and config.json["models"] == []
    retry = client.post("/api/models", json={})
    assert retry.status_code == 502 and b"private address" not in retry.data


def test_actual_agent_events_and_settings(client):
    match = {
        "id": "T1057",
        "evidence": "list processes",
        "reason": "Listed processes.",
        "confidence": 0.9,
    }
    outputs = [
        {"keywords": ["process discovery"]},
        {"selected_ids": ["T1057"], "more_keywords": []},
        {"techniques": [match]},
    ]
    responses = [Mock() for _ in outputs]
    for response, output in zip(responses, outputs):
        response.json.return_value = {
            "choices": [{"message": {"content": json.dumps(output)}, "finish_reason": "stop"}]
        }
    post = web.requests.post
    post.side_effect = responses
    settings = {
        "base_url": "http://localhost:9000/v1",
        "model": "custom",
        "include_description": False,
        "reasoning_effort": "high",
        "api_key": "secret",
        "catalog_mode": "offline",
    }
    alert = {"nested": {"message": "list processes"}}
    stream = events(client.post("/api/analyze", json={"alerts": [alert], "settings": settings}))
    assert [e["stage"] for e in stream if e["type"] == "progress"] == [
        "catalog",
        "catalog",
        "start",
        "analyze",
        "keywords",
        "search",
        "select",
        "expand",
        "verify",
        "finish",
    ]
    web.load_catalog.assert_called_once_with(None, offline=True, refresh=False)
    assert post.call_count == 3
    assert post.call_args.args == ("http://localhost:9000/v1/chat/completions",)
    assert post.call_args.kwargs["headers"] == {"Authorization": "Bearer secret"}
    assert post.call_args.kwargs["json"]["reasoning_effort"] == "high"
    assert post.call_args.kwargs["json"]["model"] == "custom"
    assert stream[-2] == {
        "type": "result",
        "index": 0,
        "result": {
            **alert,
            "mitre_attack": {"techniques": [{**match, "name": "Process Discovery"}]},
        },
    }
    assert stream[-1] == {"type": "done"}
    assert "secret" not in str(stream)


@pytest.mark.parametrize("stream_model", [True, False])
def test_model_deltas_belong_to_each_attempt_and_alert(client, monkeypatch, stream_model):
    attempts = [
        (0, "analyze", '{"keywords": ["process discovery"]}'),
        (0, "select", '{"selected_ids": ["T9999"], "more_keywords": []}'),
        (0, "retry", '{"selected_ids": ["T1057"], "more_keywords": []}'),
        (0, "verify", '{"techniques": []}'),
        (1, "analyze", '{"keywords": []}'),
    ]
    replies = iter(attempts)
    note = "  Checking evidence…\n" * 10

    def complete(self, system, data, schema):
        _, _, reply = next(replies)
        if self.on_delta:
            self.on_delta("reasoning", note)
            self.on_delta("content", reply[:3])
            self.on_delta("content", reply[3:])
        return reply

    monkeypatch.setattr(web.ChatModel, "complete", complete)
    alerts = [{"message": "list processes"}, {"message": "routine check"}]
    settings = {"include_description": False, "stream_model": stream_model}
    stream = events(client.post("/api/analyze", json={"alerts": alerts, "settings": settings}))
    deltas = []
    stage = None
    for event in stream:
        if event["type"] == "progress":
            stage = event["stage"]
        elif event["type"] == "model_delta":
            deltas.append((event["index"], stage, event["channel"], event["text"]))

    expected = []
    if stream_model:
        for index, stage, reply in attempts:
            expected.extend(
                [
                    (index, stage, "reasoning", note),
                    (index, stage, "content", reply[:3]),
                    (index, stage, "content", reply[3:]),
                ]
            )
    assert deltas == expected
    assert [e["result"] for e in stream if e["type"] == "result"] == [
        {**alert, "mitre_attack": {"techniques": []}} for alert in alerts
    ]


def test_disconnect_stops_model_during_live_response(client, monkeypatch):
    release, cancelled = Event(), Event()

    def paused(self, system, data, schema):
        self.on_delta("content", '{"keywords":')
        assert release.wait(3)
        try:
            self.on_delta("content", "[]}")
        except web._Disconnected:
            cancelled.set()
            raise
        return '{"keywords":[]}'

    monkeypatch.setattr(web.ChatModel, "complete", paused)
    response = client.post(
        "/api/analyze", json={"alerts": [{}], "settings": {"stream_model": True}}, buffered=False
    )
    try:
        lines = (json.loads(line) for line in response.response if line.strip())
        delta = next(event for event in lines if event["type"] == "model_delta")
        assert delta["text"] == '{"keywords":'
    finally:
        response.close()
        release.set()
    assert cancelled.wait(3)


def test_per_alert_error_does_not_stop_following_alerts(client):
    post = web.requests.post
    reply = Mock()
    reply.json.return_value = {
        "choices": [
            {
                "message": {"content": '{"description":"Routine.","keywords":[]}'},
                "finish_reason": "stop",
            }
        ]
    }
    post.side_effect = [requests.Timeout("private response"), reply]
    stream = events(
        client.post(
            "/api/analyze",
            json={
                "alerts": [{"message": "secret"}, {"mitre_attack": "secret"}, {"message": "ping"}],
            },
        )
    )
    assert [(e["type"], e["index"]) for e in stream if e["type"] in {"error", "result"}] == [
        ("error", 0),
        ("error", 1),
        ("result", 2),
    ]
    assert "secret" not in str(stream) and "private response" not in str(stream)
    assert stream[-2]["result"]["mitre_attack"] == {"description": "Routine.", "techniques": []}


def test_catalog_source_and_redacted_failure(client, tmp_path):
    assert client.post("/api/catalog", json={}).json == {"count": 1}
    web.load_catalog.assert_called_once_with(refresh=True)
    path = tmp_path / "private.json"
    web.load_catalog.side_effect = web.CatalogError("private content")
    stream = events(
        client.post(
            "/api/analyze",
            json={"alerts": [{}], "settings": {"catalog_mode": "file", "catalog_path": str(path)}},
        )
    )
    web.load_catalog.assert_called_with(path, offline=False, refresh=False)
    assert stream[-2]["type"] == "error" and stream[-2]["index"] is None
    assert stream[-1]["type"] == "done"
    assert "private" not in str(stream)
    assert client.post("/api/catalog", json={}).status_code == 502
    web.requests.post.assert_not_called()


def test_invalid_settings_and_untrusted_requests_do_not_launch_work(client):
    for settings in (
        {"base_url": "file:///secret"},
        {"base_url": "https://secret@host"},
        {"model": ""},
        {"catalog_mode": "file"},
        {"include_description": 1},
        {"stream_model": "false"},
    ):
        res = client.post("/api/analyze", json={"alerts": [{}], "settings": settings})
        assert res.status_code == 400 and b"secret" not in res.data
    assert client.post("/api/analyze", json={"alerts": []}).status_code == 400
    assert (
        client.post("/api/catalog", headers={"Origin": "https://other.example"}).status_code == 403
    )
    assert client.get("/api/config", headers={"Host": "other.example"}).status_code in (400, 403)
    assert client.get("/api/config", headers={"Sec-Fetch-Site": "cross-site"}).status_code == 403
    web.load_catalog.assert_not_called()
    web.requests.get.assert_not_called()


def test_first_event_precedes_catalog_load_and_disconnect_stops_analysis(client, monkeypatch):
    release, cancelled = Event(), Event()

    def blocked_load(*args, **kwargs):
        assert release.wait(3)
        return {}

    class Cancelled(web._Disconnected):
        def __init__(self):
            cancelled.set()

    monkeypatch.setattr(web, "_Disconnected", Cancelled)
    web.load_catalog.side_effect = blocked_load
    response = client.post("/api/analyze", json={"alerts": [{}]}, buffered=False)
    assert json.loads(next(iter(response.response)))["stage"] == "catalog"
    response.close()
    release.set()
    assert cancelled.wait(3)
    web.requests.post.assert_not_called()


def test_local_web_entry_and_assets(client):
    page = client.get("/")
    assert page.status_code == 200
    assert b"<title>Agentic MITRE Attribution</title>" in page.data
    assert b'name="stream_model"' in page.data
    assert b'id="input"' in page.data and b'id="activity"' in page.data
    assert "frame-ancestors 'none'" in page.headers["Content-Security-Policy"]
    for name in (
        "style.css",
        "app.mjs",
        "settings.mjs",
        "parse.mjs",
        "output.mjs",
        "ui.mjs",
        "wave.mjs",
        "icons.svg",
        "fonts/inter.woff2",
    ):
        asset = client.get("/static/" + name)
        assert asset.status_code == 200
        if name.endswith(".mjs"):
            assert "javascript" in asset.mimetype
        asset.close()
    page.close()


def test_web_batch_preserves_agent_requests_and_verdict(client):
    alert = {"id": 3, "event": {"message": "Enumerated running processes."}}
    verdict = {
        "techniques": [
            {
                "id": "T1057",
                "evidence": "running processes",
                "reason": "The process list was read.",
                "confidence": 0.94,
            }
        ]
    }
    model_outputs = [
        {"description": "Listed processes.", "keywords": ["process enumeration"]},
        {"selected_ids": ["T1057"], "more_keywords": []},
        verdict,
    ]

    def responses():
        for output in model_outputs:
            response = Mock()
            response.json.return_value = {
                "choices": [{"message": {"content": json.dumps(output)}, "finish_reason": "stop"}]
            }
            yield response

    post = web.requests.post
    post.side_effect = responses()
    expected = web.Attributor(web.load_catalog(), web.ChatModel()).enrich(alert)
    original_requests = post.call_args_list.copy()
    post.reset_mock()
    post.side_effect = responses()
    # Send the original key order as the browser does. Flask's json= test helper sorts keys.
    stream = events(
        client.post(
            "/api/analyze",
            content_type="application/json",
            data=json.dumps(
                {
                    "alerts": [alert],
                    "settings": {"api_key": "", "reasoning_effort": "", "catalog_path": ""},
                }
            ),
        )
    )
    assert post.call_args_list == original_requests
    assert stream[-2]["result"] == expected
