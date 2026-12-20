import io
import json
import sys
from unittest.mock import Mock, call

import pytest

from mitre_attribution import cli


@pytest.fixture(autouse=True)
def agent(monkeypatch):
    monkeypatch.setattr(cli, "load_catalog", Mock(return_value={"T1057": object()}))
    monkeypatch.setattr(cli, "ChatModel", Mock())
    monkeypatch.setattr(cli, "Attributor", Mock())
    agent = cli.Attributor.return_value
    agent.enrich.side_effect = lambda alert, **kwargs: {**alert, "mitre_attack": {"techniques": []}}
    return agent


def test_single_alert(monkeypatch, agent, capsys):
    monkeypatch.setattr(sys, "stdin", io.StringIO('{\n "event": {"id": 123}\n}'))
    monkeypatch.setenv("MITRE_MODEL", "local")
    monkeypatch.setenv("MITRE_BASE_URL", "http://localhost:9000/v1")
    monkeypatch.setenv("MITRE_API_KEY", "test-key")
    assert cli.main(["--offline"]) == 0
    cli.load_catalog.assert_called_once_with(None, offline=True, refresh=False)
    cli.ChatModel.assert_called_once_with(
        model="local",
        base_url="http://localhost:9000/v1",
        api_key="test-key",
        reasoning_effort=None,
    )
    agent.enrich.assert_called_once_with({"event": {"id": 123}}, include_description=True)
    output = capsys.readouterr()
    assert json.loads(output.out) == {"event": {"id": 123}, "mitre_attack": {"techniques": []}}
    assert not output.err


def test_technique_target(monkeypatch, agent):
    monkeypatch.setattr(sys, "stdin", io.StringIO("{}"))
    assert cli.main(["--technique-target", "10"]) == 0
    assert cli.Attributor.call_args.kwargs["technique_target"] == 10
    with pytest.raises(SystemExit):
        cli.main(["--technique-target", "-1"])


def test_text_file_and_options(tmp_path, monkeypatch, agent):
    path = tmp_path / "alert.txt"
    path.write_text("first line\nsecond line\n", encoding="utf-8")
    monkeypatch.setenv("MITRE_MODEL", "base")
    assert cli.main(["--text", "--no-description", "--model", "custom", str(path)]) == 0
    assert cli.ChatModel.call_args.kwargs["model"] == "custom"
    agent.enrich.assert_called_once_with(
        {"message": "first line\nsecond line"}, include_description=False
    )


def test_jsonl_reports_errors_and_continues(monkeypatch, agent, capsys):
    records = '{"id": 1}\n\nBAD_SECRET\n["MORE_SECRET"]\n{"id": 2}\n'
    monkeypatch.setattr(sys, "stdin", io.StringIO(records))
    assert cli.main(["--jsonl", "-"]) == 1
    assert agent.enrich.call_args_list == [
        call({"id": 1}, include_description=True),
        call({"id": 2}, include_description=True),
    ]
    output = capsys.readouterr()
    assert [json.loads(line)["id"] for line in output.out.splitlines()] == [1, 2]
    assert "line 3:" in output.err and "line 4:" in output.err
    assert "SECRET" not in output.err


def test_model_error_does_not_emit_partial_results(monkeypatch, agent, capsys):
    monkeypatch.setattr(sys, "stdin", io.StringIO('{"user": "secret"}'))
    agent.enrich.side_effect = RuntimeError("no model available")
    assert cli.main([]) == 1
    output = capsys.readouterr()
    assert not output.out
    assert "no model available" in output.err and "secret" not in output.err


def test_update_only_does_not_call_model(capsys):
    assert cli.main(["--update-only"]) == 0
    cli.load_catalog.assert_called_once_with(None, offline=False, refresh=True)
    cli.ChatModel.assert_not_called()
    assert json.loads(capsys.readouterr().out) == {"techniques": 1}
