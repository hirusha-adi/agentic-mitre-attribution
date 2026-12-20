# Agentic MITRE Attribution

**Can a local language model find the right ATT&CK sub-technique by refining keyword searches?**

This project explores agentic retrieval-augmented generation (RAG) for SOC alerts. A local model translates vendor-specific events into search phrases, reads matching MITRE ATT&CK Enterprise definitions and decides when to search again. Retrieval uses an in-memory keyword index and ATT&CK's parent–child relationships. It requires no embedding model or vector database.

> [!WARNING]
> I wanted to try agentic RAG without embeddings and see how well it could map SOC alerts to ATT&CK techniques.
>
> **The results so far are pretty shit.** On [ten Splunk alerts](benchmark.md#overall-results), the best exact-ID F1 was **32.7%** for DeepSeek V4.1 Flash. Qwen3.5 9B scored **20.0%** and Qwen2.5 Coder 7B scored **4.8%**. Treat the suggested tags as leads for an analyst to check. I wouldn’t trust them for automatic production tagging.

[Splunk benchmark](benchmark.md) · [Retrieval experiment](#retrieval-experiment) · [Evaluation plan](#evaluation-plan) · [Quick start](#quick-start) · [Architecture](#architecture)

## Agentic RAG workflow

```mermaid
flowchart TD
    A["Raw SOC alert"] --> B["LLM behavior extraction"]
    B --> C["Keyword search"]
    C --> D["MITRE ATT&CK catalog"]
    D -->|Matching definitions| E["LLM candidate selection"]
    E -->|New search phrases| C
    E --> F["Parent and child expansion"]
    F --> G["LLM verification"]
    G --> H["Deterministic validation"]
    H --> I["Ranked attribution results"]
```

The [example alert](examples/alert.json) reports that a PowerShell script enumerated running processes. The agent needs to account for both the interpreter and the action.

1. **Extract behaviors.** The model proposes phrases such as `PowerShell script` and `process enumeration`. It can also write a short description. Only the original alert supplies evidence.
2. **Search and refine.** The [keyword index](src/mitre_attribution/search.py) favors rare terms and matches in technique names. It interleaves hits across phrases. The model reviews the accumulated definitions alongside the alert, selects IDs and can request new phrases for up to three rounds in total.
3. **Expand and verify.** Selecting Command and Scripting Interpreter (`T1059`) brings its children, including PowerShell (`T1059.001`), into review. Selecting a child brings in its parent. Ranked review also considers additional search hits. A fresh model call checks the proposals against the alert and returns a quote, reason and confidence for each match.
4. **Validate and rank.** Python checks the schema, allowed IDs, score bounds and literal quotes against individual input values. It resolves names from the catalog and keeps the highest score per ID. When a parent and child compete, the higher score wins. Ties favor the child.

The agent requests one correction for an invalid reply. Ranked review can retain valid rows if other IDs or quotes still fail. A malformed or wholly invalid reply after retry produces an error.

## Retrieval experiment

An Exchange alert records `Add-RecipientPermission` with `SendAs` rights. How much does query wording affect the rank of [T1098.002 · Additional Email Delegate Permissions](https://attack.mitre.org/techniques/T1098/002/)?

Each hand-written query ran separately against the same 706 active techniques and sub-techniques in the [pinned Enterprise ATT&CK catalog](https://github.com/mitre/cti/blob/e79c7c53d13c08cc21ba3ad77d4f8f49bf64ff07/enterprise-attack/enterprise-attack.json). Rank 1 is the first result.

| Query | Rank of T1098.002 |
| --- | ---: |
| `SendAs` | No hits |
| `Add-RecipientPermission` | 8 |
| `mailbox SendAs permission` | 2 |
| `email delegation` | 1 |

For this technique, the only matching term in `Add-RecipientPermission` was `add`. Describing the behavior as `email delegation` moved the technique to first place.

The [Exchange benchmark trace](benchmark.md#alert-02) shows why retrieval and final attribution need separate measurements. Qwen3.5 9B found `T1098.002` in the first search and proposed it in the corrected verdict. Its evidence quote failed validation, so only the parent `T1098` survived from that family.

<details>
<summary>Reproduce the rankings without a model</summary>

Run this from the checkout with [uv](https://docs.astral.sh/uv/). It downloads the exact bundle to a temporary directory. Passing all four phrases to a single search would interleave their rankings.

```sh
uv run python - <<'PY'
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.request import urlretrieve
from mitre_attribution import TechniqueTools, load_catalog

revision = "e79c7c53d13c08cc21ba3ad77d4f8f49bf64ff07"
url = f"https://raw.githubusercontent.com/mitre/cti/{revision}/enterprise-attack/enterprise-attack.json"
with TemporaryDirectory() as directory:
    bundle = Path(directory) / "enterprise-attack.json"
    urlretrieve(url, bundle)
    tools = TechniqueTools(load_catalog(bundle))

queries = ["SendAs", "Add-RecipientPermission", "mailbox SendAs permission", "email delegation"]
for query in queries:
    ids = [hit["id"] for hit in tools.search(query, limit=16)]
    rank = ids.index("T1098.002") + 1 if "T1098.002" in ids else "No match in top 16"
    if not ids:
        rank = "No hits"
    print(query, rank)
PY
```

</details>

## Splunk benchmark

The [ten-alert benchmark](benchmark.md) compares Qwen3.5 9B, Qwen2.5 Coder 7B and DeepSeek V4.1 Flash on the same [Splunk BOTS v3 inputs](examples/alerts-splunk.json). It tracks reference IDs from search to final output and records each returned technique, quote, reason and confidence score.

## Evaluation plan

The benchmark varies the model while keeping keyword retrieval fixed. How well do the models generate search phrases on unseen alerts? How does the retrieval method affect final accuracy?

Compare a direct LLM baseline, single-pass keyword search, this iterative workflow and vector retrieval on the same held-out alerts. Pin the model, catalog and generation settings. Give retrieval methods the same candidate budget. Keep reference labels out of prompts and include benign events that resemble suspicious activity.

| Research question | What to measure |
| --- | --- |
| Does another search round help? | Recall of reference IDs in the first 5, 10 and 16 hits, then the number of new reference IDs found in later rounds. |
| Does hierarchy expansion recover specific techniques? | Exact sub-technique recall before expansion, after expansion and in the final output. |
| How does a five-match target affect precision? | Compare strict and ranked review on exact-ID precision, recall, abstentions and false positives on benign alerts. |
| Are confidence scores useful? | Group predictions by score and measure the fraction analysts confirm in each group. |
| What does iteration cost? | Calls per alert, median latency and 95th-percentile latency. |

## Quick start

Use Python 3.11+, [uv](https://docs.astral.sh/uv/) and a running [Ollama](https://docs.ollama.com/api/openai-compatibility) server with `qwen3.5:9b` or another installed model that supports JSON Schema.

```sh
ollama list
uv sync
uv run mitre-web
```

Open [127.0.0.1:8741](http://127.0.0.1:8741). The server listens on loopback only. Use `--port 9000` to change the port. You can also use the [CLI, Python or HTTP API](#other-ways-to-run).

**Before using sensitive alerts**, check **Settings**. The selected model endpoint receives the entire alert, and the browser saves runs to [local history](#local-history) by default.

1. Choose **Load example**, paste alerts or drop a file. Auto-detect accepts JSON objects, arrays, JSON Lines or one multiline text alert. Choose **Text per line** for separate log entries.
2. Select a model and click **Run analysis** (Ctrl/⌘ + Enter). Inspect search terms, candidate counts and model output in **Agent activity**.
3. In **Results**, check the evidence or export enriched JSON. Each alert gets its own result or error.

### Example output

The agent adds `mitre_attack` to the original alert and rejects inputs that already contain that field at the top level.

<details>
<summary>Example enrichment for the PowerShell alert</summary>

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

</details>

**Technique target per alert** defaults to five or more, including tentative alternatives. The UI also offers 10, 20 and **Strict review**. Strict review has no count target. Either mode can return an empty list.

**Confidence** is an uncalibrated 0–1 estimate of support for the mapping. The UI labels scores below 50% as **Low confidence**. Check each reason against the evidence. A model can quote the alert accurately and still misinterpret it.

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

The [web server](src/mitre_attribution/web.py), [CLI](src/mitre_attribution/cli.py) and Python API call [`Attributor.enrich()`](src/mitre_attribution/agent.py) once per alert. A batch shares the catalog and index. Previous alerts and saved runs never enter the model context.

The [model client](src/mitre_attribution/llm.py) requests strict JSON Schema output from `POST /v1/chat/completions`. Python runs the [catalog tools](src/mitre_attribution/tools.py) directly, so providers need no native tool calling.

## Configuration

Configure the browser in **Settings**. The CLI and web server both read the environment variables below.

| Setting | CLI flag or environment variable | Behavior |
| --- | --- | --- |
| Model | `--model`, `MITRE_MODEL` | Defaults to `qwen3.5:9b`. |
| API base URL | `--base-url`, `MITRE_BASE_URL` | Defaults to `http://127.0.0.1:11434/v1`. |
| API key | `MITRE_API_KEY` | Optional bearer token. Local Ollama needs no key. |
| Reasoning | `--reasoning-effort` | Automatic sets `none` for the default local 9B model. Other configurations use the provider default. |
| Technique target | `--technique-target N` | Use 1–20 for ranked review or 0 for strict review. |
| Description | `--no-description` | Skip the summary. |

### ATT&CK catalog

For repeatable experiments, use `--catalog PATH` to pin a local [Enterprise STIX 2.0 bundle](https://github.com/mitre/cti/tree/master/enterprise-attack). The [loader](src/mitre_attribution/catalog.py) reads active techniques and sub-techniques with [MITRE's Python library](https://github.com/mitre-attack/mitreattack-python).

Each run checks the cache at `~/.cache/mitre-attribution/enterprise-attack.json` (or under `XDG_CACHE_HOME`) in automatic mode. The loader refreshes the cache if it is missing, invalid or at least 24 hours old. If the download fails, it can reuse a valid older copy.

- **Update now** or `--update-only` refreshes the cache without calling the model. Use `--refresh` to update before analysis. Explicit refresh failures return an error.
- `--offline` reads only the cache. Analysis still needs a model endpoint.

### Local history

Use **History** to search, export, delete or reuse a run. The [history store](src/mitre_attribution/history.py) saves inputs, model, target, time and status, then records each result or error as it arrives. It excludes the configured API key and live model stream.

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

Direct clients opt into history with `settings.save_history` and model output with `settings.stream_model`. The latter adds `model_delta` events for draft JSON and any provider-supplied reasoning. The UI enables both by default. On the default local model, choose **Reasoning effort → Low** or higher to inspect reasoning.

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
