import json
import os
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
import requests

from mitre_attribution.catalog import ENTERPRISE_URL, CatalogError, Technique, load_catalog


def pattern(tid, name, **fields):
    return {
        "type": "attack-pattern",
        "id": f"attack-pattern--{uuid4()}",
        "name": name,
        "external_references": [{"source_name": "mitre-attack", "external_id": tid}],
        **fields,
    }


def bundle(*objects):
    return json.dumps(
        {
            "type": "bundle",
            "spec_version": "2.0",
            "id": f"bundle--{uuid4()}",
            "objects": objects,
        }
    ).encode()


@pytest.fixture
def download(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    get = MagicMock()
    get.return_value.__enter__.return_value.iter_content.return_value = [
        bundle(pattern("T1059", "Command and Scripting Interpreter"))
    ]
    monkeypatch.setattr(requests, "get", get)
    return get


def test_pinned_catalog_includes_only_active_techniques(tmp_path, download):
    path = tmp_path / "pinned.json"
    path.write_bytes(
        bundle(
            pattern("T1059", "Command and Scripting Interpreter"),
            pattern(
                "T1059.001",
                "PowerShell",
                x_mitre_is_subtechnique=True,
                description="Runs [PowerShell](https://example.com/). (Citation: Example)",
            ),
            pattern("T9998", "Revoked", revoked=True),
            pattern("T9999", "Deprecated", x_mitre_deprecated=True),
            {"type": "x-mitre-tactic", "id": f"x-mitre-tactic--{uuid4()}", "name": "Execution"},
        )
    )
    assert load_catalog(path) == {
        "T1059": Technique("T1059", "Command and Scripting Interpreter", ""),
        "T1059.001": Technique("T1059.001", "PowerShell", "Runs PowerShell.", "T1059"),
    }
    with pytest.raises(CatalogError):
        load_catalog(path, refresh=True)
    download.assert_not_called()


def test_cache_refresh_and_offline(tmp_path, download):
    with pytest.raises(CatalogError):
        load_catalog(offline=True)
    with pytest.raises(CatalogError):
        load_catalog(offline=True, refresh=True)
    download.assert_not_called()

    original = load_catalog()
    assert list(original) == ["T1059"]
    assert download.call_args.args == (ENTERPRISE_URL,)
    assert load_catalog() == original
    assert download.call_count == 1
    assert load_catalog(refresh=True) == original
    assert download.call_count == 2

    cache = tmp_path / "mitre-attribution" / "enterprise-attack.json"
    os.utime(cache, (0, 0))
    assert load_catalog(offline=True) == original
    assert download.call_count == 2
    download.side_effect = requests.Timeout("unreachable")
    with pytest.warns(UserWarning, match="unreachable"):
        assert load_catalog() == original
    assert download.call_count == 3


@pytest.mark.parametrize("bad_data", [b"{", bundle()])
def test_rejected_refresh_preserves_valid_cache(download, bad_data):
    original = load_catalog()
    download.return_value.__enter__.return_value.iter_content.return_value = [bad_data]
    with pytest.raises(CatalogError, match="Could not refresh"):
        load_catalog(refresh=True)
    assert load_catalog(offline=True) == original
