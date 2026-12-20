import json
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
