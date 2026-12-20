import pytest

from mitre_attribution import TechniqueTools
from mitre_attribution.catalog import Technique


@pytest.fixture
def tools():
    catalog = {
        item.id: item
        for item in [
            Technique("T1136", "Create Account", "Create an account."),
            Technique("T1136.001", "Local Account", "Create a local account. " * 50, "T1136"),
            Technique("T1136.002", "Domain Account", "Create a domain account.", "T1136"),
            Technique("T1087", "Account Discovery", "Enumerate accounts."),
            Technique("T1087.001", "Local Account", "Enumerate local accounts.", "T1087"),
        ]
    }
    return TechniqueTools(catalog)


def test_lookup_preserves_full_record_and_excerpt_lengths(tools):
    item = tools.lookup(" t1136.001 ")
    assert item.id == "T1136.001" and item.parent_id == "T1136"
    assert item.name == "Local Account" and len(item.description) > 800
    assert tools.search("create local account", limit=1) == [
        {
            "id": item.id,
            "name": "Create Account / Local Account",
            "definition": item.description[:240],
        }
    ]
    assert tools.expand(item.id)[0]["definition"] == item.description[:800]


def test_search_keeps_behavior_order_and_disambiguates_names(tools):
    queries = ["local account enumeration", "create local account"]
    hits = tools.search(queries, limit=2)
    assert [hit["name"] for hit in hits] == [
        "Account Discovery / Local Account",
        "Create Account / Local Account",
    ]
    assert tools.search("xyzzy") == []
    assert tools.search(queries, limit=0) == []
    with pytest.raises(ValueError):
        tools.search(queries, limit=-1)


def test_expand_is_one_hop_with_selected_ids_first(tools):
    assert [t["id"] for t in tools.expand("t1136.001")] == ["T1136.001", "T1136"]
    assert [t["id"] for t in tools.expand("T1136")] == ["T1136", "T1136.001", "T1136.002"]
    selected = ["T1087.001", "T1136", "T1136.002", "T1087.001"]
    assert [t["id"] for t in tools.expand(selected)] == [
        "T1087.001",
        "T1136",
        "T1136.002",
        "T1087",
        "T1136.001",
    ]
    assert tools.expand([]) == []


@pytest.mark.parametrize("tid", ["TA0002", "T9999", "T1136.999"])
def test_unknown_ids_cannot_be_expanded_or_substituted(tools, tid):
    with pytest.raises(KeyError):
        tools.lookup(tid)
    with pytest.raises(KeyError):
        tools.expand(["T1136", tid])
