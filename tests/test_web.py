import json
from threading import Event
from unittest.mock import Mock

import pytest
import requests

from mitre_attribution import web
from mitre_attribution.catalog import Technique


@pytest.fixture
def client(monkeypatch, tmp_path):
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
    app = web.create_app(history_path=tmp_path / "history.sqlite3")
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
        if data["alert"]["id"] == 1:
            return '{"keywords":[],"description":"Routine."}'
        self.on_delta("content", '{"keywords":')
        assert release.wait(3)
        try:
            self.on_delta("content", "[]}")
        except web._Disconnected:
            cancelled.set()
            raise
        return '{"keywords":[]}'

    monkeypatch.setattr(web.ChatModel, "complete", paused)
    alerts = [{"id": 1}, {"id": 2}]
    response = client.post(
        "/api/analyze",
        json={"alerts": alerts, "settings": {"stream_model": True, "save_history": True}},
        buffered=False,
    )
    try:
        lines = (json.loads(line) for line in response.response if line.strip())
        result = next(event["result"] for event in lines if event["type"] == "result")
        delta = next(event for event in lines if event["type"] == "model_delta")
        assert delta["index"] == 1 and delta["text"] == '{"keywords":'
    finally:
        response.close()
        release.set()
    assert cancelled.wait(3)
    (run,) = client.post("/api/history/search", json={}).json["runs"]
    assert (run["status"], run["processed"], run["total"]) == ("stopped", 1, 2)
    saved = client.get("/api/history/" + run["id"]).json
    assert saved["alerts"] == alerts
    assert saved["outcomes"] == [{"index": 0, "result": result, "error": None}]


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
        {"save_history": "true"},
        {"technique_target": -1},
        {"technique_target": 21},
        {"technique_target": True},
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
    assert b'id="history-tab"' in page.data and b'id="history"' in page.data
    assert b'name="technique_target"' in page.data and b'name="save_history"' in page.data
    assert b'id="input"' in page.data and b'id="activity"' in page.data
    assert "frame-ancestors 'none'" in page.headers["Content-Security-Policy"]
    for name in (
        "style.css",
        "app.mjs",
        "settings.mjs",
        "parse.mjs",
        "output.mjs",
        "history.mjs",
        "results.mjs",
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


def test_history_survives_restart_with_results_but_no_credentials_or_drafts(
    client, tmp_path, monkeypatch
):
    alerts = [{"event_id": 2**60 + 1, "message": "list processes"}, {"message": "second"}]
    match = {
        "id": "T1057",
        "evidence": "list processes",
        "reason": "Process list requested.",
        "confidence": 0.3,
    }
    outputs = iter(
        [
            {"keywords": ["process discovery"]},
            {"selected_ids": ["T1057"], "more_keywords": []},
            {"techniques": [match]},
        ]
    )
    inputs = []

    def complete(self, system, data, schema):
        inputs.append(data["alert"])
        self.on_delta("reasoning", "private reasoning")
        if data["alert"] == alerts[1]:
            self.on_delta("content", "incomplete draft")
            raise RuntimeError("private provider error")
        return json.dumps(next(outputs))

    monkeypatch.setattr(web.ChatModel, "complete", complete)
    settings = {
        "save_history": True,
        "stream_model": True,
        "technique_target": 7,
        "model": "test-model",
        "include_description": False,
        "api_key": "private credential",
    }
    stream = events(client.post("/api/analyze", json={"alerts": alerts, "settings": settings}))
    assert inputs == [alerts[0]] * 3 + [alerts[1]]
    assert "incomplete draft" in str(stream)
    result = next(e["result"] for e in stream if e["type"] == "result")
    failure = next(e["detail"] for e in stream if e["type"] == "error")

    reopened = web.create_app(history_path=tmp_path / "history.sqlite3").test_client()
    listing = reopened.post("/api/history/search", json={"query": "T1057", "offset": 0, "limit": 1})
    assert listing.headers["Cache-Control"] == "no-store"
    assert listing.json["total"] == 1
    (run,) = listing.json["runs"]
    assert (run["model"], run["target"], run["status"]) == ("test-model", 7, "partial")
    assert (run["total"], run["processed"], run["failed"], run["techniques"]) == (2, 2, 1, 1)
    assert "alerts" not in run and "outcomes" not in run
    saved = reopened.get("/api/history/" + run["id"])
    assert saved.headers["Cache-Control"] == "no-store"
    assert saved.json["alerts"] == alerts
    assert saved.json["outcomes"] == [
        {"index": 0, "result": result, "error": None},
        {"index": 1, "result": None, "error": failure},
    ]
    for secret in (
        b"private credential",
        b"private reasoning",
        b"incomplete draft",
        b"private provider error",
    ):
        assert secret not in saved.data and secret not in listing.data


def test_history_opt_out_and_isolation_between_runs(client, monkeypatch):
    complete = Mock(return_value='{"keywords":[],"description":"Routine."}')
    monkeypatch.setattr(web.ChatModel, "complete", complete)
    for text, settings in [
        ("first", {"save_history": True}),
        ("default", {}),
        ("opted out", {"save_history": False}),
    ]:
        alert = {"message": text}
        events(client.post("/api/analyze", json={"alerts": [alert], "settings": settings}))
        assert complete.call_args.args[1] == {"alert": alert}
    listing = client.post("/api/history/search", json={}).json
    assert listing["total"] == 1
    (run,) = listing["runs"]
    assert run["status"] == "completed" and run["target"] == 5
    assert client.get("/api/history/" + run["id"]).json["alerts"] == [{"message": "first"}]


def test_history_failed_run_and_protected_delete(client):
    web.load_catalog.side_effect = web.CatalogError("private catalog error")
    body = {"alerts": [{"message": "example"}], "settings": {"save_history": True}}
    for _ in range(2):
        events(client.post("/api/analyze", json=body))
    listing = client.post("/api/history/search", json={}).json
    assert listing["total"] == 2
    first, second = listing["runs"]
    assert first["status"] == "failed"
    url = "/api/history/" + first["id"]
    saved = client.get(url)
    assert saved.json["error"] and b"private catalog error" not in saved.data
    assert client.get(url, headers={"Sec-Fetch-Site": "cross-site"}).status_code == 403
    headers = {"X-History-Action": "delete"}
    for path in (url, "/api/history"):
        assert client.delete(path).status_code in (400, 403)
        foreign = {**headers, "Origin": "https://untrusted.example"}
        assert client.delete(path, headers=foreign).status_code == 403
    assert client.delete(url, headers=headers).status_code == 200
    assert client.get(url).status_code == 404
    assert client.get("/api/history/" + second["id"]).status_code == 200
    assert client.delete("/api/history", headers=headers).status_code == 200
    assert client.post("/api/history/search", json={}).json == {"runs": [], "total": 0}


def test_history_search_rejects_invalid_pagination(client):
    for body in ({"limit": 0}, {"offset": -1}, {"limit": "5"}):
        assert client.post("/api/history/search", json=body).status_code == 400


@pytest.mark.parametrize("method", ["start", "record"])
def test_history_write_failure_warns_without_losing_or_repeating_work(client, monkeypatch, method):
    write = Mock(side_effect=OSError("private database path"))
    monkeypatch.setattr(web.History, method, write)
    complete = Mock(return_value='{"keywords":[]}')
    monkeypatch.setattr(web.ChatModel, "complete", complete)
    settings = {"save_history": True, "include_description": False}
    alerts = [{"id": 1}, {"id": 2}]
    stream = events(client.post("/api/analyze", json={"alerts": alerts, "settings": settings}))
    assert [e["type"] for e in stream if e["type"] != "progress"] == [
        "history_warning",
        "result",
        "result",
        "done",
    ]
    assert [e["result"] for e in stream if e["type"] == "result"] == [
        {**alert, "mitre_attack": {"techniques": []}} for alert in alerts
    ]
    assert "private database path" not in str(stream)
    write.assert_called_once()
    assert complete.call_count == 2
