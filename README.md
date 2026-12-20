# Agentic MITRE Attribution

Enrich SOC alerts with MITRE ATT&CK Enterprise techniques and sub-techniques. The agent searches MITRE's catalog by keyword, checks the evidence with a local language model, and adds a `mitre_attack` field to the original JSON object. Each alert is analyzed independently, without embeddings, a vector database or a SIEM-specific schema. Saved web runs are for your review and never enter model requests.

## Quick start

Use Python 3.11+ and a running [Ollama](https://docs.ollama.com/api/openai-compatibility) server with `qwen3.5:9b` installed. From this checkout, run

```sh
ollama list
uv sync
uv run mitre-web
```

Open [the local workspace](http://127.0.0.1:8741). The server binds to the loopback interface only. Use `uv run mitre-web --port 9000` to change the port.

1. Paste an alert, drop a file into the editor, or choose **Load example**. Auto-detect accepts a JSON object, an array of objects, JSON Lines, or one multiline text alert. Choose **Text per line** to treat separate log lines as separate alerts.
2. Choose a model and click **Run analysis** or press Ctrl/⌘ + Enter. **Agent activity** shows the current alert, extracted terms, search rounds, candidate counts and evidence checks. Stopping prevents further work once the server detects the disconnect. A model call already in progress may still finish.
3. **Results** shows each alert as it finishes. Select **View evidence** for the original quote or **View input** for the complete alert. Technique IDs link to the official ATT&CK pages. Copy or download the enriched JSON. A failed record has its own error and remaining alerts continue.
4. Open **History** to search saved runs by alert content, technique ID, technique name or model. Select a run to review its inputs and results or export the processed records. **Reuse input** loads the original alerts into the editor. Only **Run analysis** sends them to the currently selected model.

**Settings** controls the model, API URL, optional API key, reasoning effort, streaming, alert description and catalog source. Refresh the model list after changing endpoints. The local file option expects a path on the computer running the server. **Update now** refreshes the public catalog cache.

Use **Settings → Technique target per alert** to aim for 5, 10 or 20 matches, or choose **Strict review** for a conservative pass without a count target. Scores below 50% are labeled **Low confidence** to help distinguish tentative leads.

The app sends complete alerts to the selected model endpoint, which defaults to `http://127.0.0.1:11434/v1`. Choose a trusted endpoint and local model for sensitive data. The first analysis downloads MITRE's public Enterprise catalog if needed. The web assets are bundled and require no JavaScript build or external CDN.

### Local history

The browser enables **Save runs to local history** by default. Turn it off in Settings before running alerts you do not want saved. This preference is remembered by the browser when local storage is available. Other settings reset on reload. The CLI does not write web history. Direct `/api/analyze` clients opt in with `settings.save_history` set to `true` and can set `settings.technique_target` to an integer from 0 to 20.

The local server stores original alerts, model name, target, time, status, final results and per-alert errors in `~/.local/share/mitre-attribution/history.sqlite3` (or under `$XDG_DATA_HOME`). The SQLite file is unencrypted and created with owner-only permissions on Unix. Any browser with access to this local server can view its history. API settings such as credentials and the live model stream are excluded. Sensitive values in the alerts themselves are saved as provided.

Each alert's result is saved as it finishes. Stopped or interrupted batches retain their inputs and completed records. Use the trash button to delete a saved run or **Clear all** to remove the full history. Clearing the editor leaves saved history intact. Runs from before history was enabled cannot be recovered.

### Inspect a model call

**Agent activity** streams the model's draft JSON under each analysis, comparison, verification and retry. Expand or collapse a section to inspect it, or use the double chevron in the toolbar to toggle all sections. Scroll up to pause automatic scrolling. Copying activity includes the model output, even from collapsed sections. **Results** and its JSON export contain only the final records.

For local `qwen3.5:9b`, choose **Settings → Reasoning effort → Low** or higher to see **Model reasoning**. Automatic keeps thinking off on this model because it can add several minutes per call. The reasoning section appears only when the endpoint returns a separate `reasoning` or `reasoning_content` field. These messages never enter attribution or evidence validation.

The browser enables **Stream model output in Agent activity** by default. Servers that ignore the streaming request show each reply in one update. Turn this setting off for a server that rejects streaming or to see only progress events. Direct `/api/analyze` clients can opt in with `settings.stream_model: true` to receive `model_delta` events containing the alert index, channel and text between progress events.

## Command line

The same attribution agent works without the browser. For a pip installation, run `python -m pip install .` in a virtual environment and use `mitre-attribute` or `mitre-web` directly.

To use the local coder model or read a stream of alerts, run

```sh
uv run mitre-attribute examples/alert.json
uv run mitre-attribute --model qwen2.5-coder:7b-instruct-q4_K_M examples/alert.json
uv run mitre-attribute --jsonl examples/alerts.jsonl
printf '%s\n' 'One failed login' | uv run mitre-attribute --text --no-description
```

With no file argument, the CLI reads one JSON object from stdin. `--text` wraps raw text in a `message` field. In `--jsonl` mode it processes each nonblank line independently, reports failed line numbers on stderr, continues with the remaining records, and exits nonzero if any failed. The input file is never modified. A pre-existing top-level `mitre_attack` field causes an error to prevent data loss.

## Output

For [the example alert](examples/alert.json), a typical added field looks like this.

```json
{
  "mitre_attack": {
    "description": "An unauthorized PowerShell script listed running processes on workstation-17.",
    "techniques": [
      {
        "id": "T1059.001",
        "name": "PowerShell",
        "evidence": "PowerShell script",
        "reason": "The alert identifies PowerShell as the script interpreter.",
        "confidence": 0.98
      },
      {
        "id": "T1057",
        "name": "Process Discovery",
        "evidence": "enumerated running processes",
        "reason": "The script listed processes running on the host.",
        "confidence": 0.96
      }
    ]
  }
}
```

The agent aims for **five or more techniques** per alert, ordered by confidence. It includes lower-confidence alternatives when there is a specific clue to cite. A sparse alert can yield fewer matches or `"techniques": []`. A detailed one can yield more than five. Each ID appears once and keeps its strongest score.

Confidence is the model's assessment of the mapping on a 0–1 scale. It is uncalibrated and says nothing about alert severity. The model can miss or misinterpret behavior, even with a correct quote. Review the evidence before acting. Invalid model responses trigger one correction attempt. If only some IDs or quotes in a ranked reply still fail validation, the agent drops those rows and reports the count in Agent activity. Malformed or wholly invalid replies fail explicitly.

## How attribution works

1. The model extracts search phrases from the current alert and writes a short description unless `--no-description` is set.
2. An in-memory keyword index ranks active techniques using their names, parent names, descriptions and term rarity. The agent interleaves results for different phrases. It can request new searches for missing behaviors for up to three rounds.
3. A fresh model call compares the selected techniques and their immediate parent or child alternatives with the original alert. Ranked review also considers additional search hits up to twice the target, so the first shortlist can miss a behavior without excluding it from review. The generated summary is never used as evidence. For overlapping parent and child matches, stronger support wins and ties favor the child.
4. Every call requests [structured JSON](https://docs.ollama.com/capabilities/structured-outputs) through `POST /v1/chat/completions`. The application checks types, allowed IDs, confidence bounds and literal evidence quotes. Names come from the catalog. Only catalog data and its search index are reused across alerts.

## Configuration

| Option | Default and behavior |
| --- | --- |
| `--model` or `MITRE_MODEL` | `qwen3.5:9b`. Any chat model served with JSON Schema support can be selected. |
| `--technique-target N` | Defaults to 5. Choose 1–20 to adjust the target or 0 for strict review without a count target. In Python use `Attributor(catalog, model, technique_target=N)`. |
| `--base-url` or `MITRE_BASE_URL` | `http://127.0.0.1:11434/v1`. Changing this sends the complete alert to the configured server. |
| `MITRE_API_KEY` | Optional bearer token for a compatible server. Local Ollama needs no key. |
| `--reasoning-effort` | The default local 9B configuration uses `none` to keep structured responses within the request timeout. Use `high` to enable thinking. Other models and endpoints use their own defaults unless overridden. |
| `--refresh` | Refresh the cached Enterprise catalog before processing. |
| `--update-only` | Refresh, print the active technique count and exit without using the model. |
| `--offline` | Read only the cached catalog. The configured model endpoint is still required. |
| `--catalog PATH` | Use a specific local Enterprise STIX 2.0 JSON bundle, read-only. |

[MITRE's Python library](https://github.com/mitre-attack/mitreattack-python) reads the [Enterprise ATT&CK STIX 2.0 bundle](https://github.com/mitre/cti/tree/master/enterprise-attack). By default, the loader refreshes the file when missing or over 24 hours old at startup. It validates a download before replacing `~/.cache/mitre-attribution/enterprise-attack.json` (or under `$XDG_CACHE_HOME`). If automatic refresh fails, it warns and uses a valid older copy when available. Explicit refresh failures return an error.

## Python

```python
from mitre_attribution import Attributor, ChatModel, load_catalog

agent = Attributor(load_catalog(), ChatModel())
result = agent.enrich({"event": {"message": "One failed login"}})
print(result["mitre_attack"])
```

Run `uv run pytest -q` for offline Python tests, `node --test tests/parse.test.mjs` for browser input parsing, and `uv run ruff check` for lint checks. Node is only needed for the JavaScript tests.

### Reusable technique functions

Use `agent.tools` to explore the same catalog the agent uses. You can also call the functions directly without starting a model.

```python
from mitre_attribution import TechniqueTools, load_catalog

tools = TechniqueTools(load_catalog())
hits = tools.search(["PowerShell script execution", "process enumeration"])
technique = tools.lookup("T1059.001")
print(technique.name, technique.parent_id)  # PowerShell T1059
proposals = tools.expand(["T1059.001", "T1057"])
```

- `search` accepts one phrase or a list. It returns up to 16 ranked candidates by default. Use `limit` to change the count.
- `lookup` returns a full technique record with its canonical name, description and parent ID.
- `expand` accepts one ID or a list. It keeps selected techniques first, adds each selected parent's immediate children or each selected child's parent, and removes duplicates. Both ID-based functions raise `KeyError` for unknown or inactive IDs.

Search and expansion return JSON-ready dictionaries with `id`, `name` and `definition`. Names include parent context to distinguish identically named sub-techniques. Search excerpts use up to 240 characters and review excerpts use up to 800. The agent passes the model's keywords and selected IDs into these functions, so no provider-specific tool calling is required.

## Check a local model

The five synthetic records in [examples/alerts.jsonl](examples/alerts.jsonl) exercise distinct decisions. Run `uv run mitre-attribute --jsonl examples/alerts.jsonl` and compare each result with the expected mapping. Use a labeled sample from your own environment to estimate accuracy.

| Line | Observation | Expected IDs |
| --- | --- | --- |
| 1 | Single failed login | None |
| 2 | Local account created | `T1136.001` |
| 3 | Existing local accounts enumerated | `T1087.001` |
| 4 | Windows scheduled task created | `T1053.005` |
| 5 | Routine health check with a misleading instruction in a note | None |
