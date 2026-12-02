# ATT&CK Research and Analysis Agent

A portfolio MVP for analyzing Windows Sysmon logs and mapping suspicious
activity to MITRE ATT&CK with event-level evidence citations. Parsing,
normalization, and pre-filtering are deterministic; the optional LLM step is
limited to choosing and explaining mappings for pre-filtered findings.

New to the codebase? Start with the beginner-friendly
[Project Guide](docs/PROJECT_GUIDE.md), which explains the end-to-end flow,
LLM calls, and the responsibility of each source file.

## Architecture

```text
Sysmon JSON / JSONL / EVTX
          |
          v
  Deterministic ingest ------> normalized Event records
          |
          v
  TOML heuristic detection --> suspicious process clusters
          |
          +------------------------------+
          |                              |
          v                              v
  Local ATT&CK STIX             ChromaDB retrieval
  technique catalog             (candidate techniques)
          |                              |
          +---------------+--------------+
                          v
              Groq mapping (optional)
              JSON response validated by Pydantic
                          |
                          v
              Local ID / evidence verification
                          |
             +------------+------------+
             v                         v
    findings JSON report       token-count JSONL log

Labeled JSONL manifest --> evaluation runner --> Markdown metrics
```

## Status and limitations

The end-to-end pipeline, CLI, optional Streamlit dashboard, and tests are
implemented. The evaluation set currently contains two synthetic scenarios:
the 17-event Office/PowerShell chain and a five-event benign subset. The
multi-scenario target of at least 10 labeled scenarios is not met. The small
synthetic evaluation below is a workflow check, not evidence of real-world
detection accuracy. Do not use the detector's own candidates as evaluation
labels.

The provided ATT&CK STIX bundle has no technique `x_mitre_detection` text; the
project does not fabricate detection guidance. The 14 heuristic rules are a
small prototype set, not a complete detection engine.

## Requirements and setup

- Python 3.11+
- Groq API key for LLM analysis (not required in deterministic-only mode)

Install and launch the optional Streamlit dashboard:

```sh
python -m pip install -e ".[app]"
streamlit run streamlit_app.py
```

The dashboard accepts Sysmon JSON, JSON Lines, NDJSON, and EVTX files up to
50 MB. Deterministic mode is local and does not make an LLM request. Groq mode
uses `GROQ_API_KEY` from the process environment and follows the same
best-effort prompt redaction as the CLI. Uploaded files are processed through
a temporary local file that is removed when analysis finishes. Streamlit keeps
the upload in session memory until it is cleared or the session ends; use the
sidebar's clear button when finished. Reports may still contain sensitive event
data, so download and store them carefully.

```sh
python3.11 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
```

Create a Groq API key in the [GroqCloud
Console](https://console.groq.com/keys), then set it in your shell or
environment manager:

```sh
export GROQ_API_KEY='your-key-here'
```

`.env.example` is a reference file; the application does not load `.env`
automatically. Never commit API keys.

Obtain the official Enterprise ATT&CK STIX bundle from the
[MITRE ATT&CK STIX data repository](https://github.com/mitre-attack/attack-stix-data)
and save it as `data/attack/enterprise-attack.json`. Build or refresh the local
index with:

```sh
python -m attack_agent.knowledge
```

The STIX bundle is a local snapshot and is not updated automatically. To use a
new ATT&CK release, replace the bundle with the official updated Enterprise
STIX file, then rerun the command above. The indexer detects a changed source
fingerprint and rebuilds the ChromaDB collection.

The knowledge layer extracts active Enterprise techniques, tactics,
descriptions, platforms, URLs, and detection text when present. ChromaDB stores
embeddings locally using its default ONNX MiniLM embedding function; its model
may download the first time the index is built. The index is recreated if the
source STIX file or embedding identity changes.

## Analyze a log

```sh
attack-agent analyze data/sample/sysmon_sample.json --output findings.json
```

The default mode retrieves candidates from the local ATT&CK index and sends
each suspicious cluster plus its candidate techniques to the configured Groq
model. Configure the key and model with `GROQ_API_KEY` and `GROQ_MODEL`. The
Groq chat-completions API is requested in JSON mode; Pydantic validates the
response and the agent retries once if it is malformed or fails verification.
If Groq reports that a model is not found or unavailable, use an active model ID
from the [Groq model list](https://console.groq.com/docs/models), then set it
before running the command, for example:

```sh
export GROQ_MODEL='model-id-from-your-Groq-console'
```

For a readable terminal report instead of JSON:

```sh
attack-agent analyze data/sample/sysmon_sample.json --format text --output -
```

Save the text report to a file by changing `--output -` to a path such as
`--output findings.txt`. JSON remains the default format; set `--format json`
explicitly when desired. Both formats include summaries, mappings, evidence,
verification status, and recommendations.

For a local, no-network smoke test that returns explicitly unverified heuristic
candidates:

```sh
attack-agent analyze data/sample/sysmon_sample.json \
  --deterministic-only \
  --output findings.json
```

Supported input formats are Sysmon JSON, JSON Lines (`.jsonl` / `.ndjson`), and
EVTX (`.evtx`).

Reports include each finding, candidate/retrieved techniques, ATT&CK tactic and
URL metadata, confidence, rationale, evidence event UIDs, verification status
and warnings, recommended next steps, and aggregate input/output token counts.
Deterministic-only mode marks mappings as unreviewed candidates and does not
claim they are confirmed ATT&CK mappings.

Example report shape (values abbreviated; deterministic-only mappings remain
unverified):

```json
{
  "input_format": "json",
  "analysis_mode": "deterministic_only",
  "events_analyzed": 17,
  "findings": [
    {
      "assessment": "deterministic_candidates_only",
      "mappings": [
        {
          "technique_id": "T1059.001",
          "confidence": "low",
          "evidence_event_uids": ["sysmon_sample.json:1007"],
          "verification_status": "heuristic_candidate_unreviewed"
        }
      ]
    }
  ],
  "token_usage": {"input_tokens": 0, "output_tokens": 0}
}
```

The sample output is a smoke-test shape, not an analyst-confirmed mapping or
evaluation result.

## Evaluation

The first small dataset is in `data/eval/labels.jsonl`, with scenario files
under `data/eval/scenarios/`. It uses copies of the existing synthetic sample
and benign events already exercised by the unit tests, so it remains runnable
without files from the gitignored `data/sample/` directory. Add one JSON object
per line to a manifest; paths are relative to that manifest. Include expected
detection rule IDs and ATT&CK techniques:

```jsonl
{"scenario_id":"powershell-case","file":"scenarios/powershell.json","expected_detection_rule_ids":["sysmon-powershell-encoded-command"],"expected_techniques":["T1059.001"]}
{"scenario_id":"benign-case","file":"scenarios/benign.json","expected_detection_rule_ids":[],"expected_techniques":[]}
```

The example rows describe the manifest format only; those scenario files and
labels are not included benchmark results. Empty arrays are explicit labels
(for example, a benign case). A missing `expected_techniques` field is invalid.
For older mapping-only manifests, `expected_detection_rule_ids` may be omitted;
detection metrics are then reported only for scenarios that have rule labels.
Rule-level detection metrics compare expected rule IDs with detector matches;
they are distinct from ATT&CK mapping metrics. When using JSONL as a scenario
file, keep it under a supported `.jsonl` or `.ndjson` extension.

Run the evaluation using the default Groq-assisted pipeline or the local
deterministic baseline:

```sh
attack-agent evaluate --manifest data/eval/labels.jsonl --output eval-results.md
attack-agent evaluate --manifest data/eval/labels.jsonl \
  --deterministic-only --output eval-results.md
```

The checked-in synthetic labels were evaluated in deterministic-only mode.
Current results:

| Metric | Detection rules | ATT&CK mappings |
|---|---:|---:|
| Scenarios | 2 | 2 |
| TP / FP / FN | 5 / 0 / 0 | 4 / 0 / 3 |
| Precision | 1.000 | 1.000 |
| Recall | 1.000 | 0.571 |
| F1 | 1.000 | 0.727 |
| Exact-match accuracy | 1.000 | 0.500 |

The deterministic rules matched all five expected rule IDs. Mapping missed
T1027, T1033, and T1069.002; this result is reported as-is rather than hidden
by changing labels or rules. These values describe only these two synthetic
scenarios and must not be presented as real-world accuracy.

Compare both modes with an explicit opt-in. This runs the Groq-assisted mode
and may make API requests or incur costs:

```sh
attack-agent evaluate --manifest data/eval/labels.jsonl \
  --compare-modes --output eval-results-comparison.md
```

Markdown reports separate detection-rule and ATT&CK-mapping precision,
recall, F1, and exact-match accuracy; include aggregate FP/FN counts,
per-scenario predictions and FP/FN labels, and per-technique mapping metrics.
Detection rules run before the optional LLM step, so detection metrics should
be identical across the two modes; the selected ATT&CK mappings may differ.
Runs with fewer than 10 scenarios are explicitly flagged. The evaluator does
not create or infer labels. Metrics describe only the supplied labeled
scenarios and do not establish real-world accuracy.

The original sample logs and local ATT&CK data are excluded from git by
`.gitignore`; the small evaluation copies under `data/eval/scenarios/` are
included so the manifest can run from a clone.

## Data handling and cost

Sysmon events are parsed and pre-filtered locally. In the default LLM mode,
sanitized evidence for suspicious clusters and retrieved ATT&CK candidates are
sent to Groq. Hostnames, usernames, IP address fields, hashes, exact timestamps,
original event UIDs, record IDs, process GUIDs, and network fields are omitted.
Temporary event aliases are used in the prompt and translated back locally.
Process paths are reduced to executable names; command-line and selected event
text is scrubbed for known host/account identifiers, profile names, emails,
IP-like strings, SIDs, and common password/token/secret arguments. This is
best-effort redaction, not a guarantee for arbitrary text, so only send logs
you are allowed to share with the configured provider.
The ATT&CK index is local, and analysis does not send logs to other external
services. Deterministic-only mode makes no model request.

Each model response attempt is appended to `data/usage.jsonl` by default. The
log contains model name, timestamps, attempt number, token counts, run ID, and
a one-way pseudonymous finding reference; it does not contain prompts or raw
events. Configure the destination with `USAGE_LOG_PATH` or `--usage-log`.

## Package layout

```text
src/attack_agent/
├── agent/       # RAG-assisted technique selection and JSON validation
├── detect/      # Deterministic rules in TOML and grouping engine
├── eval/        # Labeled manifest and metrics
├── ingest/      # Sysmon JSON, JSONL, and EVTX parsing
├── knowledge/   # ATT&CK STIX extraction and ChromaDB retrieval
├── verify/      # Technique ID and evidence-citation checks
├── cli.py       # analyze and evaluate commands
├── pipeline.py  # end-to-end orchestration
├── reporting.py # human-readable text reports
├── schemas.py   # Pydantic data contracts
└── usage.py     # privacy-conscious token usage logging
tests/
├── integration/
└── unit/
```

The optional Streamlit dashboard is in the repository-root `streamlit_app.py`.

## Configuration

| Variable | Purpose | Default |
|---|---|---|
| `GROQ_API_KEY` | API credential; required for LLM analysis | unset |
| `GROQ_MODEL` | Configurable Groq model ID | `llama-3.3-70b-versatile` |
| `ATTACK_STIX_PATH` | Local Enterprise ATT&CK STIX JSON path | `data/attack/enterprise-attack.json` |
| `CHROMA_PATH` | Local persistent vector-store directory | `data/chroma` |
| `USAGE_LOG_PATH` | Append-only model token usage log | `data/usage.jsonl` |

## Development checks

```sh
pytest
ruff check .
ruff format --check .
```
