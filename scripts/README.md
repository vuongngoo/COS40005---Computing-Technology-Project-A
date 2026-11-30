# Scripts

Python tooling for the **Detection-as-Code** repository: Sigma rules are written in `rules/`,
validated, converted to Wazuh XML, regression-tested against a labelled corpus, and deployed to a
Wazuh manager. These scripts are run by the CI workflow (see [`/.github/workflows
/CI_PIPELINE.md`](../docs/CI_PIPELINE.md))
but every one of them can also be run locally.

## Overview

| Script | Pipeline step | Purpose | Needs network | Needs secrets |
|---|---|---|---|---|
| [`process_rules.py`](#process_rulespy) | 1 | Validate Sigma rules (metadata, ATT&CK tags, pySigma) and write a demo JSON | Yes (downloads MITRE ATT&CK) | No |
| [`convert_wazuh.py`](#convert_wazuhpy) | 2 | Convert Sigma YAML to Wazuh XML rules (pcre2) | No | No |
| [`fp_check.py`](#fp_checkpy) | 3 | Replay converted regexes on the labelled corpus (TP / FN / FP) | No | No |
| [`make_corpus.py`](#make_corpuspy) | one-off | Build `tests/corpus/corpus.jsonl` from raw Wazuh archive logs | No | No |
| [`AI_Rule_Suggesting_Module.py`](#ai_rule_suggesting_modulepy) | optional | Ask an LLM (OpenRouter) for complementary Sigma rule candidates | Yes | `OPENROUTER_API_KEY` |
| [`deploy_wazuh_api.py`](#deploy_wazuh_apipy) | 4 | Upload the rules bundle to a Wazuh manager, validate, roll back on error, restart | Reaches Wazuh API | Wazuh API credentials |

```
rules/*.yml ──► process_rules.py ──► convert_wazuh.py ──► out/wazuh/*.xml ──► deploy_wazuh_api.py ──► Wazuh manager
                 (validate)           (Sigma -> XML)            │
                                                                ▼
tests/corpus/corpus.jsonl ◄── make_corpus.py          fp_check.py (TP / FN / FP gate)
                                         
rules/*.yml ──► AI_Rule_Suggesting_Module.py ──► AI_rules/ (review only, never auto-deployed)
```

## Requirements

- Python 3.12 (used by CI; 3.10+ is required because the code uses `match` statements)
- Packages:

```bash
pip install pyyaml pysigma requests
```

`deploy_wazuh_api.py` uses only the standard library.

## Repository layout (as expected by the scripts)

```
rules/                      Sigma rules (*.yml) – the source of truth
scripts/                    This directory
tests/
  corpus/corpus.jsonl       Labelled events used by fp_check.py (committed)
  corpus_windows.csv        Time windows used by make_corpus.py to label benign activity
  corpus_labels.yml         Attack / lookalike signatures used by make_corpus.py
out/
  converted/                Demo JSON written by process_rules.py
  wazuh/                    Wazuh XML written by convert_wazuh.py (+ sigma_rules_bundle.xml)
  rejected/                 Copies of newly added rules that failed validation and were removed
AI_rules/                   AI-generated candidates (generated / validated / rejected)
```

---

## `process_rules.py`

**Pipeline step 1 – syntax and metadata check.**

```bash
python scripts/process_rules.py                            # check ALL rules in rules/
python scripts/process_rules.py rules/a.yml rules/b.yml    # check ONLY these files
python scripts/process_rules.py --remove-failed rules/a.yml   # CI mode: delete NEW invalid rules
```

### What it checks

For each rule file:

1. The file is valid YAML and a single mapping.
2. Required fields exist: `title, id, status, author, date, tags, logsource, detection, level, falsepositives`.
3. Values are sane:
   - `level` ∈ `informational | low | medium | high | critical`
   - `status` ∈ `stable | test | experimental | deprecated | unsupported`
   - `id` is a valid UUID and is **not used by any other file** in `rules/`
   - `date` is `YYYY-MM-DD`
   - `falsepositives` is not empty
   - `detection.condition` exists
4. ATT&CK tags: the script downloads the MITRE ATT&CK Enterprise STIX bundle and verifies that every
   `attack.tXXXX[.XXX]` tag refers to an existing, non-revoked, non-deprecated technique. At least one
   valid technique tag is required.
5. pySigma can parse the rule and every condition (this catches conditions that reference
   selections that do not exist).

Rules that pass are also written as a demo JSON to `out/converted/<stem>.json`
(the real conversion happens in `convert_wazuh.py`).

### Removing rejected rules (`--remove-failed`)

A failing rule is deleted **only if all of the following are true**; otherwise it is kept and just reported:

1. `--remove-failed` was passed.
2. Running in GitHub Actions on a `push` event.
3. Specific files were passed on the command line (a full scan never deletes).
4. The file lives directly in `rules/` and ends in `.yml`.
5. The file is **new** in this push (proved via `BASE_SHA` and `git cat-file`); existing rules that were
   edited are never deleted.

A copy of every removed file is saved to `out/rejected/` first.

### Exit code / outputs

- Exit `1` if any checked rule failed (or the ATT&CK dataset could not be downloaded), otherwise `0`.
- Emits `::error file=...::` annotations and appends a table to `$GITHUB_STEP_SUMMARY`.

| Variable | Meaning |
|---|---|
| `BASE_SHA` | Commit before the push; used to decide whether a file is new |
| `GITHUB_ACTIONS`, `GITHUB_EVENT_NAME` | Used to decide whether deletion is allowed |
| `GITHUB_STEP_SUMMARY` | Markdown summary file written by the script |

---

## `convert_wazuh.py`

**Pipeline step 2 – Sigma → Wazuh XML via pySigma.**

```bash
python scripts/convert_wazuh.py                         # convert ALL rules in rules/
python scripts/convert_wazuh.py rules/a.yml rules/b.yml # convert ONLY these files
```

Output: one `out/wazuh/<rule-stem>.xml` per rule, wrapped in `<group name="sigma,">`.

### How the conversion works

1. The Sigma condition tree is converted into **DNF** (a list of OR-branches, each an AND of literals).
2. Each branch becomes one Wazuh `<rule>` with `<field type="pcre2">` (or `<regex type="pcre2">` for
   keyword searches). `NOT` is expressed with `negate="yes"`.
3. Several OR-ed values on the same field are merged into a single alternation regex to save branches.
4. Plain Sigma strings are case-insensitive (`(?i)`), `|cased` strings are not; wildcards become `.*` / `.`,
   and values are anchored (`^…$`) unless they start/end with `*`.
5. Every literal backslash becomes `\\+` and every `"` becomes `\\*"` so the regex survives Wazuh's
   escaping of JSON-decoded Windows events.

### Key configuration (top of the file)

| Constant | Meaning |
|---|---|
| `LOGSOURCE_PARENT_GROUP` | Maps `(product, category)` to a Wazuh parent group. Supported: `windows/process_creation → sysmon_event1`, `network_connection → sysmon_event3`, `process_access → sysmon_event_10`, `file_event → sysmon_event_11`. Other log sources fail with a clear message. |
| `LEVELS` | Sigma level → Wazuh level (`informational 3, low 5, medium 8, high 12, critical 15`) |
| `FIELD_MAP` | Special field names (`EventID`, `Channel`, `Provider_Name`, `Computer`); any other field becomes `win.eventdata.<field with lower-cased first letter>` |
| `ID_BASE`, `ID_SLOTS`, `MAX_BRANCHES` | Wazuh rule ID range, see below |

### Wazuh rule IDs

The ID block is derived **deterministically from the Sigma UUID**:

```
base = 100000 + (uuid.int % 1900) * 10      # range 100000 … 118999, 10 IDs per rule
```

Branch *i* of a rule uses `base + i`. A rule may expand to at most **10 branches**
(`MAX_BRANCHES`); larger rules must be simplified or split. If two rules map to the same block, the
conversion fails with a message asking you to change one UUID.

### Not supported (conversion fails loudly, nothing is dropped silently)

`cidr`, `lt/lte/gt/gte`, `exists`, `fieldref`, `null`, boolean values, timestamp parts, query expressions,
correlation rules, and log sources that are not in `LOGSOURCE_PARENT_GROUP`.

### Exit code

`1` if any file failed to convert, or if no rules were found on a full scan; otherwise `0`.
A results table is appended to `$GITHUB_STEP_SUMMARY`.

---

## `fp_check.py`

**Pipeline step 3 – regression test on the labelled corpus.**

```bash
python scripts/fp_check.py                        # all rules in rules/
python scripts/fp_check.py rules/T1003.002.yml    # only these rules
python scripts/fp_check.py --corpus path/to/corpus.jsonl
```

No Wazuh server is needed. The script imports `convert_wazuh.py` (the **same** converter that builds the
deployed XML), then runs every branch's pcre2 checks over each event in `tests/corpus/corpus.jsonl`.

### Metrics per rule

| Column | Meaning |
|---|---|
| TP | Attack events of the rule's own ATT&CK technique that the rule detected |
| FN | Attack events of its technique that the rule **missed** |
| FP | **Ordinary** benign events on which the rule fired |
| Lookalike | Benign events that legitimately resemble the attack (info only) |
| Note | Hits on events flagged `expect_miss` (accepted known false negatives) |

The rule's technique is the first `attack.tXXXX[.XXX]` tag. Status is `PASS`, `FAIL`, or `NO-DATA`
(no attack events for that technique in the corpus).

### Exit code

`1` (CI fails) if any rule has **FN > 0** or **FP > 0** on ordinary benign events. Lookalike hits and
`expect_miss` events never fail the build.

---

## `make_corpus.py`

**One-off tool – build the labelled corpus from raw Wazuh archive logs.** Run it on the machine that holds
the raw logs (for example the Wazuh server); commit the resulting `tests/corpus/corpus.jsonl`.

```bash
python scripts/make_corpus.py \
    --archive corpus_raw/ossec-archive-27.json.gz \
    --archive corpus_raw/archives_28_full.json \
    --windows tests/corpus_windows.csv \
    --labels  tests/corpus_labels.yml \
    --out     tests/corpus/corpus.jsonl \
    [--agent <agent-name>]
```

| Argument | Description |
|---|---|
| `--archive` | Wazuh `archives.json` or `.json.gz`; repeatable |
| `--windows` | CSV with columns `kind, start_utc, end_utc, what`; rows whose `kind` starts with `benign` define benign time windows (`YYYY-MM-DD HH:MM:SS`, UTC) |
| `--labels` | YAML with `attack_signatures` and `lookalike_signatures` |
| `--out` | Output JSONL file |
| `--agent` | Optional: keep only events from this agent |

### Labelling logic

- Only Sysmon process-creation events (`eventID` 1) are kept; duplicates are removed.
- Event inside a benign window → `label: benign`, `cls: lookalike` if it matches a lookalike signature,
  otherwise `cls: ordinary`.
- Event outside all benign windows that matches an attack signature → `label: attack`, with `technique`
  and `expect_miss`.
- Anything else is dropped (cannot be labelled with confidence).

Signature format (`corpus_labels.yml`):

```yaml
attack_signatures:
  - technique: T1003.002
    image: [reg.exe]              # image file name(s)
    all: ["save", "hklm\\sam"]    # every string must appear in the command line (lower-case)
    any: ["sam", "system"]        # at least one must appear (optional)
    expect_miss: false            # optional: accepted false negative
lookalike_signatures:
  - name: legit-reg-export
    image: [reg.exe]
    all: ["export"]
```

Each output line contains `id, ts, eventID, label, cls/name or technique/expect_miss, eventdata{image, commandLine, parentImage, originalFileName}`.

---

## `AI_Rule_Suggesting_Module.py`

**Optional – generate complementary Sigma rule candidates with one OpenRouter request.**

```bash
export OPENROUTER_API_KEY="sk-or-..."          # PowerShell: $env:OPENROUTER_API_KEY = "sk-or-..."
python scripts/AI_Rule_Suggesting_Module.py --input rules/T1003.002.yml
```

By default the script asks for **3** distinct rules and writes
`AI_rules/<input-stem>_ai_1.yml`, `_ai_2.yml`, `_ai_3.yml`.

### Arguments

| Argument | Default | Description |
|---|---|---|
| `--input` | required | Existing Sigma rule used as context |
| `--prompt` / `--prompt-file` | built-in prompt | One-run extra instruction (mutually exclusive) |
| `--output-dir` / `--output` | `AI_rules` | Output directory, or base file name (`_1`, `_2`, … is appended); mutually exclusive |
| `--num-rules` | `3` | Number of candidates (1–5) in a single API call |
| `--model` | `$OPENROUTER_MODEL` or `nvidia/nemotron-3.5-super-vl:free` | OpenRouter model ID |
| `--temperature` | `0.3` | 0–2 |
| `--max-tokens` | `12000` | Maximum generated tokens |
| `--timeout` | `180` | HTTP read timeout (seconds) |
| `--force` | off | Overwrite existing candidate files |

### Environment

| Variable | Required | Description |
|---|---|---|
| `OPENROUTER_API_KEY` | yes | Never hard-code or commit it |
| `OPENROUTER_MODEL` | no | Overrides the default model |

### Safeguards

- The source rule is treated as **data**, not as instructions (prompt-injection mitigation); input is limited to 100 000 characters.
- The response must be valid YAML with exactly the requested number of documents, each with all required Sigma fields, a non-empty
  `tags`, `falsepositives`, `logsource`, a `detection.condition` plus at least one selection, and unique titles.
- Each candidate receives a **fresh UUID**; nothing is written unless the whole response validates.
- Truncated, empty, refused or content-filtered responses are reported as errors.
- Candidates are **untrusted**: they are not converted, tested or deployed. A human must review them and
  promote them into `rules/`, where the normal pipeline applies.

---

## `deploy_wazuh_api.py`

**Pipeline step 4 – deploy the bundle to a Wazuh manager through the Wazuh API.** Standard library only.

```bash
python scripts/deploy_wazuh_api.py out/wazuh/sigma_rules_bundle.xml
```

### Environment

| Variable | Required | Description |
|---|---|---|
| `WAZUH_API_URL` | yes | e.g. `https://10.1.0.71:55000` |
| `WAZUH_API_USER` | yes | API user, e.g. `wazuh-wui` |
| `WAZUH_API_PASSWORD` | yes | API password |
| `WAZUH_API_VERIFY_TLS` | no | Set to `true` to verify the certificate (off by default because Wazuh ships a self-signed certificate) |
| `WAZUH_RESTART_GRACE` | no | Seconds to wait before polling after a restart (default `15`) |
| `WAZUH_POLL_SECONDS` | no | Polling interval (default `5`) |
| `WAZUH_RESTART_TIMEOUT` | no | Maximum wait for the manager to return (default `240`) |

### Flow

1. Refuse to run if the bundle is missing or contains no `<rule` elements.
2. Log in (JWT).
3. **Back up** the existing `sigma_rules.xml` (stored in `/var/ossec/etc/rules/`). If the file exists but cannot be read, abort without changing anything.
4. Upload the bundle (`overwrite=true`).
5. Ask Wazuh to **validate** the configuration. On failure: **roll back** (restore the old file, or delete the new one if none existed) and exit `1`.
6. Restart the manager and poll (re-authenticating, because the API restarts too) until `wazuh-analysisd` is `running`; otherwise exit `1`.

---

## Typical local workflow

```bash
# 1. Validate and convert everything
python scripts/process_rules.py
python scripts/convert_wazuh.py

# 2. Check detection quality
python scripts/fp_check.py

# 3. Build the bundle and (optionally) deploy
cat out/wazuh/*.xml > out/wazuh/sigma_rules_bundle.xml
export WAZUH_API_URL=https://wazuh.example:55000 WAZUH_API_USER=... WAZUH_API_PASSWORD=...
python scripts/deploy_wazuh_api.py out/wazuh/sigma_rules_bundle.xml
```
