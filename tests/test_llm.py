import json
from io import BytesIO
from unittest.mock import Mock, patch

import pytest
import requests

from mitre_attribution.agent import Keywords
from mitre_attribution.llm import ChatModel


@patch("mitre_attribution.llm.requests.post")
def test_openai_schema_and_messages(post):
    schema = Keywords.model_json_schema()
    model = ChatModel(model="custom", base_url="http://localhost:9000/v1/", api_key="secret")
    choice = {"message": {"content": '{"keywords":[]}'}, "finish_reason": "stop"}
    post.return_value.json.return_value = {"choices": [choice]}
    for message in ["first", "second"]:
        assert model.complete("policy", {"alert": message}, schema) == '{"keywords":[]}'
    assert post.call_count == 2
    assert post.call_args.args == ("http://localhost:9000/v1/chat/completions",)
    opts = post.call_args.kwargs
    assert not opts["allow_redirects"]
    assert opts["headers"] == {"Authorization": "Bearer secret"}
    assert "secret" not in repr(model)
    req = opts["json"]
    assert req["model"] == "custom"
    assert req["messages"] == [
        {"role": "system", "content": "policy"},
        {"role": "user", "content": json.dumps({"alert": "second"})},
    ]
    assert req["response_format"] == {
        "type": "json_schema",
        "json_schema": {"name": "Keywords", "strict": True, "schema": schema},
    }
    assert "reasoning_effort" not in req
    assert "stream" not in req


@patch("mitre_attribution.llm.requests.post")
def test_model_failures_are_safe(post):
    model = ChatModel(reasoning_effort="none")
    schema = Keywords.model_json_schema()
    post.return_value.json.return_value = {"choices": []}
    with pytest.raises(RuntimeError, match="envelope"):
        model.complete("", {}, schema)
    assert post.call_args.kwargs["json"]["reasoning_effort"] == "none"
    post.return_value.json.return_value = {
        "choices": [{"message": {"content": "{}"}, "finish_reason": "length"}]
    }
    with pytest.raises(RuntimeError, match="cut short"):
        model.complete("", {}, schema)
    post.side_effect = requests.HTTPError("private-response", response=Mock(status_code=400))
    with pytest.raises(RuntimeError, match="HTTP 400") as exc:
        model.complete("", {}, schema)
    assert "private-response" not in str(exc.value)


@patch("mitre_attribution.llm.requests.post")
def test_reasoning_default_is_scoped_to_local_9b(post):
    post.return_value.json.return_value = {
        "choices": [{"message": {"content": "{}"}, "finish_reason": "stop"}]
    }
    for model, expected in [
        (ChatModel(), "none"),
        (ChatModel(reasoning_effort="high"), "high"),
        (ChatModel(model="different-model"), None),
        (ChatModel(base_url="http://localhost:8000/v1"), None),
    ]:
        model.complete("", {}, Keywords.model_json_schema())
        assert post.call_args.kwargs["json"].get("reasoning_effort") == expected


def _delta(finish_reason=None, **fields):
    return {"choices": [{"delta": fields, "finish_reason": finish_reason}]}


def _sse(*events):
    response = requests.Response()
    response.status_code = 200
    response.headers["Content-Type"] = "text/event-stream; charset=utf-8"
    lines = [
        ": keep-alive",
        *(
            "data: " + (event if isinstance(event, str) else json.dumps(event, ensure_ascii=False))
            for event in events
        ),
    ]
    response.raw = BytesIO(("\r\n\r\n".join(lines) + "\r\n\r\n").encode())
    return response


@patch("mitre_attribution.llm.requests.post")
def test_stream_separates_provider_commentary_and_reassembles_utf8_json(post):
    post.return_value = _sse(
        _delta(role="assistant", content=None),
        _delta(reasoning="Checking "),
        _delta(reasoning_content="evidence."),
        {"choices": []},
        _delta(content='{"keywords":'),
        _delta(content='["café"]'),
        _delta("stop", content="}"),
        "[DONE]",
    )
    emitted = []
    model = ChatModel(on_delta=lambda channel, text: emitted.append((channel, text)))
    schema = Keywords.model_json_schema()
    result = model.complete("policy", {"alert": "example"}, schema)
    options = post.call_args.kwargs
    assert options["stream"] and options["json"]["stream"]
    assert options["json"]["response_format"]["json_schema"]["schema"] == schema
    assert result == '{"keywords":["café"]}'
    assert emitted == [
        ("reasoning", "Checking "),
        ("reasoning", "evidence."),
        ("content", '{"keywords":'),
        ("content", '["café"]'),
        ("content", "}"),
    ]


@patch("mitre_attribution.llm.requests.post")
def test_server_ignoring_stream_emits_single_reply(post):
    post.return_value.headers = {"Content-Type": "application/json"}
    post.return_value.json.return_value = {
        "choices": [{"message": {"content": "{}"}, "finish_reason": "stop"}]
    }
    callback = Mock()
    assert ChatModel(on_delta=callback).complete("", {}, Keywords.model_json_schema()) == "{}"
    callback.assert_called_once_with("content", "{}")
    post.return_value.close.assert_called_once()


@pytest.mark.parametrize(
    "tail",
    [
        [],
        ["[DONE]"],
        [_delta("length"), "[DONE]"],
        [_delta("content_filter"), "[DONE]"],
        [_delta(content=["private"])],
        [{"error": {"message": "private"}}],
        ["invalid private data"],
    ],
)
def test_stream_rejects_incomplete_or_malformed_output(tail):
    model = ChatModel(on_delta=Mock())
    with (
        patch(
            "mitre_attribution.llm.requests.post", return_value=_sse(_delta(content="{}"), *tail)
        ),
        pytest.raises(RuntimeError) as exc,
    ):
        model.complete("", {}, Keywords.model_json_schema())
    assert "private" not in str(exc.value)


@patch("mitre_attribution.llm.requests.post")
def test_stream_cancellation_closes_connection_immediately(post):
    response = post.return_value = _sse(_delta(content="{"), _delta("stop", content="}"))
    callback = Mock(side_effect=RuntimeError("cancelled"))
    with pytest.raises(RuntimeError, match="cancelled"):
        ChatModel(on_delta=callback).complete("", {}, Keywords.model_json_schema())
    callback.assert_called_once_with("content", "{")
    assert response.raw.closed
