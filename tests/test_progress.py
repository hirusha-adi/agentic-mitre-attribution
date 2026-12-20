import json
from unittest.mock import Mock

import pytest

from mitre_attribution import Attributor, ChatModel
from mitre_attribution.catalog import Technique

CATALOG = {
    "T1059": Technique("T1059", "Command and Scripting Interpreter", ""),
    "T1059.001": Technique("T1059.001", "PowerShell", "", "T1059"),
}
ALERT = {"message": "PowerShell ran on private-host"}
PLAN = {"keywords": ["PowerShell"], "description": "PowerShell ran on private-host."}
SELECT = {"selected_ids": ["T1059.001"], "more_keywords": []}
MATCH = {
    "id": "T1059.001",
    "evidence": "PowerShell ran on private-host",
    "confidence": 0.95,
    "reason": "The alert names the interpreter.",
}


def test_progress_tracks_model_calls_without_changing_attribution():
    replies = [
        PLAN,
        {"selected_ids": [], "more_keywords": ["interpreter"]},
        SELECT,
        {"techniques": [MATCH]},
    ]
    model = Mock(spec=ChatModel)
    model.complete.side_effect = list(map(json.dumps, replies))
    original = Attributor(CATALOG, model).enrich(ALERT)
    events = []

    def report(stage, detail):
        events.append((stage, detail, observed.complete.call_count))

    observed = Mock(spec=ChatModel)
    observed.complete.side_effect = list(map(json.dumps, replies))
    assert Attributor(CATALOG, observed, progress=report).enrich(ALERT) == original
    assert model.complete.call_args_list == observed.complete.call_args_list
    assert [(stage, calls) for stage, _, calls in events] == [
        ("analyze", 0),
        ("keywords", 1),
        ("search", 1),
        ("select", 1),
        ("keywords", 2),
        ("search", 2),
        ("select", 2),
        ("expand", 3),
        ("verify", 3),
        ("finish", 4),
    ]
    assert "Round 2" in events[5][1]
    assert "T1059.001" in events[7][1]
    assert "2 techniques" in events[8][1]
    assert "1 technique" in events[-1][1]
    assert "private-host" not in str(events)


def test_empty_plan_skips_search_and_verification():
    model = Mock(spec=ChatModel)
    model.complete.return_value = '{"keywords":[]}'
    progress = Mock()
    Attributor(CATALOG, model, progress=progress).enrich(ALERT, include_description=False)
    assert [item.args[0] for item in progress.call_args_list] == ["analyze", "finish"]
    assert "0 techniques" in progress.call_args.args[1]


def test_retries_are_reported_without_leaking_invalid_responses():
    model = Mock(spec=ChatModel)
    model.complete.side_effect = [
        "invalid private response",
        json.dumps(PLAN),
        json.dumps(SELECT),
        json.dumps({"techniques": [dict(MATCH, evidence="private fabricated evidence")]}),
        '{"techniques":[]}',
    ]
    progress = Mock()
    Attributor(CATALOG, model, progress=progress).enrich(ALERT)
    stages = [item.args[0] for item in progress.call_args_list]
    assert stages[:2] == ["analyze", "retry"]
    assert stages[-3:] == ["verify", "retry", "finish"]
    assert "private" not in str(progress.call_args_list)


def test_cancellation_propagates_before_the_next_model_call():
    model = Mock(spec=ChatModel)
    model.complete.return_value = json.dumps({"keywords": ["PowerShell\n" + "a" * 300]})

    def cancel(stage, detail):
        if stage == "keywords":
            assert "\n" not in detail and len(detail) <= 160
        if stage == "select":
            raise ConnectionAbortedError

    with pytest.raises(ConnectionAbortedError):
        Attributor(CATALOG, model, progress=cancel).enrich(ALERT, include_description=False)
    assert model.complete.call_count == 1
