# Agentic MITRE Attribution

Map SOC alerts from any SIEM to MITRE ATT&CK Enterprise techniques and sub-techniques. The agent adds a `mitre_attack` field to each alert with an optional summary, ranked matches, evidence quotes, reasons and confidence scores.

## Quick start

Use Python 3.11+, [uv](https://docs.astral.sh/uv/) and a running [Ollama](https://docs.ollama.com/api/openai-compatibility) server with `qwen3.5:9b` or another installed model that supports JSON Schema.

```sh
ollama list
uv sync
uv run mitre-web
```

Open [127.0.0.1:8741](http://127.0.0.1:8741). The server listens on loopback only. Use `--port 9000` to change the port. You can also use the [CLI, Python or HTTP API](#other-ways-to-run).

**Before using sensitive alerts**, check **Settings**. The selected model endpoint receives the entire alert, and the browser saves runs to [local history](#local-history) by default.

1. Choose **Load example**, paste alerts or drop a file. Auto-detect accepts a JSON object, an array of objects, JSON Lines or one multiline text alert. Choose **Text per line** for separate log entries.
2. Select a model and click **Run analysis** (Ctrl/⌘ + Enter). Expand a step in **Agent activity** to inspect the search terms, candidate counts and streaming model output.
3. In **Results**, compare techniques, select **View evidence** to check a quote or export enriched JSON. Results appear as each alert finishes. A failed alert has its own error and the batch continues.

## Architecture

```mermaid
flowchart TD
    Browser["Web UI"] <-->|"Alerts and live events"| Web["Flask API"]
    Web <-->|"Optional"| History[("SQLite history")]
    Web <--> Agent["Attributor"]
    CLI["CLI or Python"] <--> Agent
    Agent <-->|"Structured JSON"| Model["OpenAI-compatible model"]
    Agent <-->|"Search, expand, lookup"| Tools["TechniqueTools"]
    Bundle["ATT&CK STIX bundle"] -->|mitreattack-python| Tools
```

The [web server](src/mitre_attribution/web.py), [CLI](src/mitre_attribution/cli.py) and Python API all call [`Attributor.enrich()`](src/mitre_attribution/agent.py) once per alert. A batch shares the catalog and its in-memory keyword index. Each alert gets fresh model requests. Previous alerts and saved runs never enter the model context.

The [model client](src/mitre_attribution/llm.py) requests strict JSON Schema output from `POST /v1/chat/completions`. The model chooses search phrases and candidate IDs. Python runs the [catalog tools](src/mitre_attribution/tools.py) directly. This requires no embeddings, vector database or provider-specific tool calling.

### How one alert becomes a result

The [example alert](examples/alert.json) says “An unauthorized PowerShell script enumerated running processes on this host.”

1. **Extract behaviors.** The model proposes search phrases such as `PowerShell script` and `process enumeration`. It can also write a one-sentence description. Only the original alert supplies evidence.
2. **Search and refine.** The [keyword index](src/mitre_attribution/search.py) gives more weight to rare terms and matches in technique names. It interleaves hits across phrases so both behaviors get considered. The model selects IDs and can request new phrases for up to three search rounds in total.
3. **Review related techniques.** The agent expands selected IDs to include immediate parents or children. For example, selecting Command and Scripting Interpreter (`T1059`) brings PowerShell (`T1059.001`) into review. Ranked review also considers additional search hits. A fresh model call compares proposals with the original alert.
4. **Validate and rank.** Python checks the schema, proposed IDs, score bounds and whether each quote occurs in a single input value. It resolves names from the catalog, keeps the highest score per ID and sorts by confidence. When a parent and child compete, the higher score wins. Ties favor the child.

The agent requests one correction for an invalid reply. Ranked review can keep valid rows if other IDs or quotes still fail. A malformed or wholly invalid reply after retry produces an error.

### Example output

Only the added field is shown. The agent preserves the input fields and rejects alerts that already contain a top-level `mitre_attack` field.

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

**Technique target per alert** defaults to five or more, including tentative alternatives. You can raise the target to 10 or 20, or choose **Strict review** for directly supported matches without a target. Sparse evidence can yield fewer matches or an empty list.

**Confidence** is an uncalibrated 0–1 estimate of support for the mapping. The UI labels scores below 50% as **Low confidence**. Check each reason against the evidence. A model can quote the alert accurately and still misinterpret it.

## Configuration

Use **Settings** in the browser or these options with `mitre-attribute`. The server also reads the environment variables below.

| Setting | CLI flag or environment variable | Behavior |
| --- | --- | --- |
| Model | `--model`, `MITRE_MODEL` | Defaults to `qwen3.5:9b`. |
| API base URL | `--base-url`, `MITRE_BASE_URL` | Defaults to `http://127.0.0.1:11434/v1`. |
| API key | `MITRE_API_KEY` | Optional bearer token. Local Ollama needs no key. |
| Reasoning | `--reasoning-effort` | Automatic sets `none` for the default local 9B model. Other configurations use the provider default. |
| Technique target | `--technique-target N` | Use 1–20 for ranked review or 0 for strict review. |
| Description | `--no-description` | Skip the summary. |

### ATT&CK catalog

In automatic mode, the [loader](src/mitre_attribution/catalog.py) checks the [Enterprise STIX 2.0 bundle](https://github.com/mitre/cti/tree/master/enterprise-attack) at the start of each run. It refreshes the cache if missing, invalid or at least 24 hours old. [MITRE's Python library](https://github.com/mitre-attack/mitreattack-python) reads active techniques and sub-techniques before the loader replaces the cache. If automatic refresh fails, the loader warns and uses a valid older copy when available.

The cache lives at `~/.cache/mitre-attribution/enterprise-attack.json`. Set `XDG_CACHE_HOME` to change the cache root.

- **Update now** or `--update-only` refreshes the cache without calling the model. Use `--refresh` to update before analysis. An explicit refresh failure returns an error.
- `--offline` reads only the cache. `--catalog PATH` reads a specific local bundle. Both still require a model endpoint for analysis.

### Local history

In **History**, search by alert content, technique or model. Export or delete a run, or select **Reuse input** to load the alerts into the editor without starting analysis.

The [history store](src/mitre_attribution/history.py) saves inputs, model, target, time and status, then records each result or error as it arrives. Interrupted batches retain completed work. The store excludes the configured API key and live model stream.

SQLite stores alerts **unencrypted** at `~/.local/share/mitre-attribution/history.sqlite3` (or under `XDG_DATA_HOME`). Anyone with access to the local server can view them. Turn off **Save runs to local history** before a run to exclude it. The browser remembers this preference. The CLI and Python agent never write web history.

## Other ways to run

### Command line

```sh
uv run mitre-attribute examples/alert.json
uv run mitre-attribute --model qwen2.5-coder:7b-instruct-q4_K_M --jsonl examples/alerts.jsonl
printf '%s\n' 'One failed login' | uv run mitre-attribute --text --no-description
```

The CLI reads one JSON object from a file or stdin and writes enriched JSON to stdout. `--text` wraps input in a `message` field. `--jsonl` skips blank lines, reports failed line numbers on stderr and continues. Any failure results in a nonzero exit code.

### Python

```python
from mitre_attribution import Attributor, ChatModel, load_catalog

agent = Attributor(load_catalog(), ChatModel(), technique_target=5)
result = agent.enrich({"message": "One failed login"})
print(result["mitre_attack"])
```

Use `agent.tools` or create `TechniqueTools` independently to explore the catalog without calling a model.

```python
from mitre_attribution import TechniqueTools, load_catalog

tools = TechniqueTools(load_catalog())
hits = tools.search(["PowerShell script", "process enumeration"], limit=16)
technique = tools.lookup("T1059.001")
proposals = tools.expand(["T1059.001", "T1057"])
```

`search` and `expand` return dictionaries with `id`, `name` and `definition`. `lookup` returns the full record including `parent_id`. Unknown or inactive IDs raise `KeyError` in `lookup` and `expand`.

### Streaming HTTP API

With `mitre-web` running, submit a nonempty array of alert objects. The response streams newline-delimited JSON events for progress, results, errors and completion.

```sh
curl -N http://127.0.0.1:8741/api/analyze \
  -H 'Content-Type: application/json' \
  -d '{"alerts":[{"message":"One failed login"}],"settings":{"technique_target":0}}'
```

Direct API clients enable live model output and history by setting `settings.stream_model` and `settings.save_history` to `true` independently. Model streaming adds `model_delta` events for draft JSON and any provider-supplied reasoning.

The web UI streams model output by default. For the default local model, choose **Reasoning effort → Low** or higher to inspect reasoning. Disable model streaming if the endpoint rejects it.

## Checks

Run the offline test suite and lint checks from the checkout. Node.js is only needed for the browser parsing tests.

```sh
uv run pytest -q
node --test tests/parse.test.mjs
uv run ruff check
```

To check a live model, run `uv run mitre-attribute --jsonl examples/alerts.jsonl` and compare the five [synthetic alerts](examples/alerts.jsonl) in order.

| Line | Observation | Expected IDs |
| --- | --- | --- |
| 1 | Single failed login | None |
| 2 | Local account created | `T1136.001` |
| 3 | Existing local accounts enumerated | `T1087.001` |
| 4 | Windows scheduled task created | `T1053.005` |
| 5 | Routine health check with a misleading instruction in a note | None |
