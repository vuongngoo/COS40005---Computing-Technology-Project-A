# CI Pipeline

This document describes the GitHub Actions workflow (`.github/workflows/ci.yml`, workflow name **CI**) that
validates, converts, tests and deploys the Sigma detection rules. Script details are in
[`scripts/README.md`](../scripts/README.md).

> Tip: keep this file outside `.github/workflows/`, `rules/`, `scripts/` and `tests/`; those paths trigger the workflow.

## 1. Triggers

| Event | Condition |
|---|---|
| `push` | branch `main`, and changed paths match `.github/workflows/**`, `rules/**`, `scripts/**` or `tests/**` |
| `pull_request` | same path filters |

Default permissions are `contents: read`; individual jobs raise them only when needed.

## 2. Pipeline at a glance

```
                      ┌─────────────────────────────┐
 push / PR  ────────► │ process-rules               │
                      │  1. find changed rules      │
                      │  2. validate (process_rules)│
                      │  3. commit removal (push)   │
                      │  4. AI candidates (push)    │
                      │  5. validate AI candidates  │
                      │  6. convert to Wazuh        │
                      │  7. upload artifacts        │
                      └──────────────┬──────────────┘
                      ┌──────────────┴──────────────┐
                      │ detection-test (fp_check)   │   runs in parallel
                      └──────────────┬──────────────┘
              needs: both jobs pass  │
        ┌────────────────────────────┼──────────────────────────────┐
        ▼ (pull_request)             ▼ (push to main,               ▼ (push to main,
   automerge                         WAZUH_DEPLOY != 'true')        WAZUH_DEPLOY == 'true')
   gh pr merge --auto --squash       deploy  (dry run)              deploy-wazuh (real, self-hosted)
```

## 3. Jobs

### 3.1 `process-rules` — checks (every PR and push)

Runs on `ubuntu-latest` with `contents: write` (needed to commit removals). The job name is intended
to be used as a **required status check** for branch protection.

| # | Step | Runs on | What it does |
|---|---|---|---|
| 1 | Checkout (`fetch-depth: 0`), Python 3.12, `pip install pyyaml pysigma requests` | all | Full history is needed for `git diff` and new-file detection |
| 2 | **Find changed rules** | all | Computes the base commit (PR base SHA, or `github.event.before`). If the base is all zeros (first push) every file in `rules/` is used; otherwise `git diff --diff-filter=AM` lists **added/modified** `rules/*.yml\|yaml`. Deleted rules are skipped. Outputs `files` and `base`. |
| 3 | **Check changed original rules** | files changed | `process_rules.py --remove-failed` on the changed files (syntax, metadata, live ATT&CK check, pySigma). Fails the job if a rule is invalid. |
| 4 | **Commit removal of rejected original rules** | push, files changed, `always()` | If `process_rules.py` deleted newly added invalid rules, commits `CI: remove rejected rules (run <id>)` as `github-actions[bot]`, rebases and pushes to `main`. |
| 5 | **Generate AI rule candidates** | **push only** | For each changed rule, runs `AI_Rule_Suggesting_Module.py --num-rules 3 --output-dir AI_rules/generated`. Skipped with a warning if `OPENROUTER_API_KEY` is missing. Failures are warnings and never block the pipeline. |
| 6 | **Validate AI candidates** | push only | Runs `process_rules.py` on each candidate separately; passes are moved to `AI_rules/validated/`, failures to `AI_rules/rejected/`. Counts go to the job summary. Invalid AI output never blocks the pipeline. |
| 7 | **Convert changed original rules to Wazuh** | files changed | `convert_wazuh.py` on the changed original rules (AI candidates are **not** converted). |
| 8 | **Save converted output** | `always()` | Uploads `out/` as artifact `converted-rules`. |
| 9 | **Save AI rule candidates** | push, `always()` | Uploads `AI_rules/` as artifact `ai-rule-candidates`. |

### 3.2 `detection-test` — corpus regression test

Runs in parallel with `process-rules` on every PR and push. Installs `pyyaml pysigma` and executes
`python scripts/fp_check.py` over **all** rules in `rules/` against `tests/corpus/corpus.jsonl`.

The job **fails** when a rule misses an attack event of its own technique (FN) or fires on an ordinary
benign event (FP). Lookalike hits and accepted known misses are informational.

### 3.3 `automerge` — pull requests only

`needs: [process-rules, detection-test]`. Enables GitHub auto-merge (`gh pr merge --auto --squash`),
so the PR merges automatically once all required checks pass. Requires `pull-requests: write` and
`contents: write`.

### 3.4 `deploy` — dry run (default)

Condition: `push` to `main` **and** repository variable `WAZUH_DEPLOY != 'true'`. `needs: [process-rules, detection-test]`.

1. Validates **all** rules in `rules/` with `process_rules.py` and converts them with `convert_wazuh.py`.
2. Ensures `out/wazuh/sigma_rules_bundle.xml` exists (if the converter did not create it, the step concatenates `out/wazuh/*.xml`).
3. Prints what would be deployed (`/var/ossec/etc/rules/sigma_rules.xml`) and the first 50 lines of the bundle. **Nothing is sent to Wazuh.**
4. Uploads the bundle as artifact `wazuh-bundle-dry-run`.

### 3.4 `deploy-wazuh` — real deployment

Condition: `push` to `main` **and** `vars.WAZUH_DEPLOY == 'true'`. Runs on a **self-hosted Linux runner**
(`[self-hosted, linux]`) that can reach the Wazuh API. `needs: [process-rules, detection-test]`.

1. Creates a virtualenv and installs `pyyaml pysigma requests`.
2. Validates and converts all rules, builds the bundle (same as the dry run).
3. Runs `scripts/deploy_wazuh_api.py out/wazuh/sigma_rules_bundle.xml`: back up → upload → validate → roll back on error → restart → wait for `wazuh-analysisd`.

## 4. Configuration

Set under **Settings → Secrets and variables → Actions**.

| Name | Type | Used by | Description |
|---|---|---|---|
| `OPENROUTER_API_KEY` | secret | AI generation | Optional; step is skipped when absent |
| `OPENROUTER_MODEL` | variable | AI generation | Optional model override |
| `WAZUH_DEPLOY` | variable | deploy jobs | `true` = real deploy, anything else = dry run |
| `WAZUH_API_URL` | variable | deploy-wazuh | e.g. `https://10.1.0.71:55000` |
| `WAZUH_API_USER` | secret | deploy-wazuh | Wazuh API user |
| `WAZUH_API_PASSWORD` | secret | deploy-wazuh | Wazuh API password |
| `WAZUH_API_VERIFY_TLS` | variable | deploy-wazuh | `true` to verify the TLS certificate |

## 5. Artifacts

| Artifact | Produced by | Contents |
|---|---|---|
| `converted-rules` | `process-rules` | `out/` (demo JSON, Wazuh XML, `rejected/` copies) |
| `ai-rule-candidates` | `process-rules` (push) | `AI_rules/generated`, `validated`, `rejected` |
| `wazuh-bundle-dry-run` | `deploy` | `sigma_rules_bundle.xml` |

The job summary (`$GITHUB_STEP_SUMMARY`) also shows per-rule tables for the syntax check, Wazuh conversion,
corpus test and AI candidate validation.

## 6. Security and safety design

- **Secrets never reach pull requests.** AI generation runs only on `push` to `main`, so fork PRs cannot access `OPENROUTER_API_KEY`.
- **AI output is untrusted.** Candidates are validated and stored as review artifacts only; they are never converted, tested against the corpus or deployed until a human moves them into `rules/`.
- **Destructive actions are tightly limited.** Only *newly added* invalid rules are auto-removed, only on pushes, and a copy is always kept in `out/rejected/`. Edited existing rules are reported, never deleted.
- **Deployment is gated and reversible.** Both the validation job and the corpus test must pass; the real deploy is opt-in (`WAZUH_DEPLOY`), validates on the manager, and rolls back the previous rules file on failure.

## 7. Day-to-day usage

**Adding or changing a rule**
1. Create a branch and add or edit `rules/<name>.yml`.
2. Open a PR. `process-rules` and `detection-test` run; fix any `::error` annotations.
3. When checks are green, auto-merge squashes the PR into `main`.
4. On `main`, the AI step may produce candidates (download `ai-rule-candidates`), and the deploy job runs (dry run or real).

**Enabling real deployment**
1. Register a self-hosted Linux runner that can reach the Wazuh API.
2. Add the `WAZUH_API_*` secrets and variables.
3. Set repository variable `WAZUH_DEPLOY=true`.

## 8. Troubleshooting

| Symptom | Likely cause / fix |
|---|---|
| `Cannot download MITRE ATT&CK dataset` | Runner has no access to `raw.githubusercontent.com`; retry or check network/proxy |
| `ATT&CK ID 'tXXXX' does not exist or is deprecated/revoked` | Fix the `attack.t…` tag |
| `duplicate id, also used by …` | Generate a new UUID for the rule |
| `Wazuh rule ID block … already used by …` | Two UUIDs collide modulo 1900; change one UUID |
| `condition expands to N Wazuh rules (limit 10)` | Simplify or split the Sigma rule |
| `logsource … has no Wazuh parent group` | Add the log source to `LOGSOURCE_PARENT_GROUP` in `convert_wazuh.py` |
| `fp_check` reports FN / FP | Adjust the rule's detection logic, or fix/extend the labelled corpus |
| `OPENROUTER_API_KEY is not configured` warning | Expected when AI suggestions are not enabled |
| Deploy rolled back | Read the validation message in the job log; the previous `sigma_rules.xml` was restored |
| Manager did not return after restart | Increase `WAZUH_RESTART_TIMEOUT` or check the manager on the server |

## 9. Known notes

- AI candidates are validated only with `process_rules.py` (metadata + pySigma); they are not checked for convertibility or against the corpus.
- The converter header comment says `convert_to_wazuh.py`, while the script is named `convert_wazuh.py` (cosmetic).
- The converter writes one XML file per rule; `sigma_rules_bundle.xml` is built by the workflow's "Make sure the bundle exists" fallback by concatenating `out/wazuh/*.xml`.
- `detection-test` and the deploy jobs scan **all** rules, while the checks in `process-rules` cover only changed files.
