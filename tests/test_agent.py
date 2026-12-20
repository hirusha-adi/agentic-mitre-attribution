import json
from unittest.mock import Mock

import pytest

from mitre_attribution.agent import Attributor, _contains
from mitre_attribution.catalog import Technique
from mitre_attribution.llm import ChatModel
from mitre_attribution.search import TechniqueSearch

CATALOG = {
    t.id: t
    for t in [
        Technique("T1059", "Command and Scripting Interpreter", "Execute commands or scripts."),
        Technique("T1059.001", "PowerShell", "Use PowerShell for execution.", "T1059"),
        Technique("T1057", "Process Discovery", "List running processes."),
        Technique("T1087", "Account Discovery", "Enumerate accounts."),
        Technique("T1087.001", "Local Account", "List local users.", "T1087"),
        Technique("T1136", "Create Account", "Create accounts."),
        Technique("T1136.001", "Local Account", "Create a local account.", "T1136"),
        Technique("T1546.013", "PowerShell Profile", "Run scripts on startup.", "T1546"),
    ]
}

ALERT = {"sensor": [{"activity": "PowerShell enumerated running processes."}], "unknown": None}
PLAN = {"description": "PowerShell listed processes.", "keywords": ["PowerShell"]}
POWERSHELL = {
    "id": "T1059.001",
    "evidence": "PowerShell",
    "reason": "The interpreter was explicitly identified.",
    "confidence": 0.95,
}
PROCESSES = {
    "id": "T1057",
    "evidence": "enumerated running processes",
    "reason": "Running processes were listed.",
    "confidence": 0.9,
}


def scripted(*responses, target=5):
    model = Mock(spec=ChatModel)
    model.complete.side_effect = [json.dumps(r) for r in responses]
    return Attributor(CATALOG, model, technique_target=target)


def test_search_differentiates_parents_and_interleaves_behaviors():
    index = TechniqueSearch(CATALOG)
    assert index.search(["create local account"])[0] == "T1136.001"
    assert index.search(["local account enumeration"])[0] == "T1087.001"
    assert index.search(["PowerShell script execution", "process enumeration"], 2) == [
        "T1059.001",
        "T1057",
    ]
    assert index.search(["t1059.001"]) == ["T1059.001"]
    assert index.search(["xyzzy"]) == []


def test_agent_searches_again_and_reviews_all_evidence():
    agent = scripted(
        PLAN,
        {"selected_ids": ["T1059.001"], "more_keywords": ["process discovery"]},
        {"selected_ids": ["T1057"], "more_keywords": []},
        {"techniques": [POWERSHELL, PROCESSES, POWERSHELL, dict(POWERSHELL, id="T1059")]},
    )
    result = agent.enrich(ALERT)
    assert "mitre_attack" not in ALERT
    assert result == {
        **ALERT,
        "mitre_attack": {
            "description": PLAN["description"],
            "techniques": [
                {**POWERSHELL, "name": "PowerShell"},
                {**PROCESSES, "name": "Process Discovery"},
            ],
        },
    }
    first, second, review = agent.model.complete.call_args_list[1:]
    assert first.args[1]["results"] == agent.tools.search(PLAN["keywords"])
    proposals = review.args[1]["proposals"]
    expanded = agent.tools.expand(["T1059.001", "T1057"])
    assert proposals[: len(expanded)] == expanded
    assert proposals[len(expanded) :] == [
        hit for hit in second.args[1]["results"] if hit["id"] not in {t["id"] for t in expanded}
    ]
    assert "T1057" not in first.args[2]["properties"]["selected_ids"]["items"]["enum"]
    assert "T1057" in second.args[2]["properties"]["selected_ids"]["items"]["enum"]
    assert review.args[2]["$defs"]["Match"]["properties"]["id"]["enum"] == [
        t["id"] for t in proposals
    ]
    assert "description" not in review.args[1]  # The model's summary isn't evidence.


def test_ranked_review_reaches_beyond_two_and_keeps_more_than_five():
    catalog = {
        f"T40{i:02}": Technique(f"T40{i:02}", f"Activity {i}", "Inventory activity.")
        for i in range(8)
    }
    matches = [
        {"id": tid, "confidence": score, "evidence": "inventory", "reason": "Inventory activity."}
        for tid, score in zip(catalog, [0.2, 0.6, 0.1, 0.89, 0.95, 0.35])
    ]
    model = Mock(spec=ChatModel)
    model.complete.side_effect = [
        '{"keywords":["inventory"]}',
        '{"selected_ids":["T4000","T4001"],"more_keywords":[]}',
        json.dumps({"techniques": [*matches, dict(matches[4], confidence=0.01)]}),
    ]
    items = Attributor(catalog, model).enrich(
        {"message": "An inventory was requested."}, include_description=False
    )["mitre_attack"]["techniques"]
    assert [item["confidence"] for item in items] == [0.95, 0.89, 0.6, 0.35, 0.2, 0.1]
    assert len({item["id"] for item in items}) == 6
    assert "top 5" in model.complete.call_args.args[0]


def test_strict_review_skips_alternatives_and_custom_target_is_requested():
    for target in (0, 10):
        agent = scripted(
            PLAN,
            {"selected_ids": ["T1059.001"], "more_keywords": []},
            {"techniques": [POWERSHELL]},
            target=target,
        )
        assert len(agent.enrich(ALERT)["mitre_attack"]["techniques"]) == 1
        prompt, data, _ = agent.model.complete.call_args.args
        if target:
            assert "top 10" in prompt
        else:
            assert data["proposals"] == agent.tools.expand(["T1059.001"])
            assert "top 5" not in prompt


def test_parent_selection_can_be_refined():
    agent = scripted(
        {"keywords": ["T1059"]},
        {"selected_ids": ["T1059"], "more_keywords": []},
        {"techniques": [POWERSHELL]},
    )
    result = agent.enrich(ALERT, include_description=False)
    assert result["mitre_attack"] == {"techniques": [{**POWERSHELL, "name": "PowerShell"}]}


def test_uncertain_child_does_not_displace_stronger_parent():
    agent = scripted(
        PLAN,
        {"selected_ids": ["T1059.001"], "more_keywords": []},
        {"techniques": [dict(POWERSHELL, confidence=0.2), dict(POWERSHELL, id="T1059")]},
    )
    matches = agent.enrich(ALERT)["mitre_attack"]["techniques"]
    assert [m["id"] for m in matches] == ["T1059"]


def test_abstention_and_isolation_between_alerts():
    agent = scripted(
        {"keywords": ["xyzzy"]},
        {"selected_ids": [], "more_keywords": ["XYZZY"]},
        {"keywords": []},
    )
    for alert in ({"private": "previous record"}, {"event": "ping"}):
        assert agent.enrich(alert, include_description=False) == {
            **alert,
            "mitre_attack": {"techniques": []},
        }
    last = agent.model.complete.call_args_list[-1]
    assert last.args[1] == {"alert": {"event": "ping"}}
    assert "previous record" not in str(last)


def test_empty_search_can_recover_with_new_keywords():
    agent = scripted(
        {"keywords": ["xyzzy"]},
        {"selected_ids": [], "more_keywords": ["PowerShell"]},
        {"selected_ids": ["T1059.001"], "more_keywords": []},
        {"techniques": [POWERSHELL]},
    )
    assert agent.enrich(ALERT, include_description=False)["mitre_attack"]["techniques"]
    first_search = agent.model.complete.call_args_list[1].args[2]
    assert first_search["properties"]["selected_ids"]["maxItems"] == 0


def test_scalar_evidence_requires_an_exact_json_value():
    alert = {"events": [1472000, None, True]}
    assert _contains(alert, "1472000")
    assert _contains(alert, "true")
    for invalid in ("4720", "None", "null", "True", "events"):
        assert not _contains(alert, invalid)


def test_unlisted_selection_is_retried_then_rejected():
    bad = {"selected_ids": ["T1057"], "more_keywords": []}  # Active but never retrieved.
    agent = scripted(PLAN, bad, bad)
    with pytest.raises(RuntimeError, match="Invalid Selection"):
        agent.enrich(ALERT)
    assert agent.model.complete.call_count == 3


@pytest.mark.parametrize(
    "change",
    [
        {"id": "TA0002"},
        {"id": "T9999"},
        {"id": "T1087.001"},
        {"confidence": -0.1},
        {"confidence": 1.1},
        {"confidence": "0.8"},
        {"reason": "   "},
        {"extra": 1},
        {"evidence": "a fabricated quote"},
    ],
)
def test_invalid_verdict_is_not_emitted(change):
    bad = {"techniques": [{**POWERSHELL, **change}]}
    agent = scripted(PLAN, {"selected_ids": ["T1059.001"], "more_keywords": []}, bad, bad)
    with pytest.raises(RuntimeError, match="Invalid Verdict") as exc:
        agent.enrich(ALERT)
    assert "fabricated quote" not in str(exc.value)


def test_mixed_ranked_retry_keeps_only_candidates_with_valid_ids_and_evidence():
    mixed = {
        "techniques": [
            POWERSHELL,
            dict(POWERSHELL, id="T9999"),
            dict(POWERSHELL, id="T1059", evidence="not present in the alert"),
        ]
    }
    agent = scripted(PLAN, {"selected_ids": ["T1059.001"], "more_keywords": []}, mixed, mixed)
    agent.progress = Mock()
    result = agent.enrich(ALERT)
    assert result["mitre_attack"]["techniques"] == [{**POWERSHELL, "name": "PowerShell"}]
    assert agent.model.complete.call_count == 4
    agent.progress.assert_any_call("discard", "Omitted 2 unverified candidates after retry")


def test_malformed_response_can_recover_and_alert_collision_is_safe():
    agent = scripted("malformed", {"keywords": []})
    assert agent.enrich(ALERT, include_description=False)["mitre_attack"]["techniques"] == []
    with pytest.raises(ValueError, match="reserved"):
        agent.enrich({"mitre_attack": {"vendor": "original"}})
    assert agent.model.complete.call_count == 2


def test_follow_up_searches_are_bounded_even_with_fresh_queries():
    agent = scripted(
        PLAN,
        {"selected_ids": ["T1059.001"], "more_keywords": ["script"]},
        {"selected_ids": [], "more_keywords": ["interpreter"]},
        {"selected_ids": [], "more_keywords": ["execution"]},
        {"techniques": [POWERSHELL]},
    )
    assert agent.enrich(ALERT)["mitre_attack"]["techniques"][0]["id"] == "T1059.001"
    assert agent.model.complete.call_count == 5
