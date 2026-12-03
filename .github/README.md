# CI Workflow Notes

Notes for `.github/workflows/ci.yml`.

## When it runs

Pushes to `main` and pull requests that change `.github/workflows/**`, `rules/**`, `scripts/**` or `tests/**`.

## Modules

| Module | Job id | Runs after |
|---|---|---|
| Rule Syntax Checking | `process-rules` | starts immediately |
| Rule Converting | `convert-rules` | syntax checking |
| Rule Testing | `detection-test` | starts immediately |
| Report Generating | `coverage-report` | testing |
| Rule Deploying | `deploy`, `deploy-wazuh` | checking, converting, testing |
| AI Rule Suggesting | `ai-suggest` | syntax checking |
| Auto-merge (helper) | `automerge` | checking, converting, testing |

## 1. Rule Syntax Checking

- Runs on every PR and every push to `main`.
- Finds added and modified rules. Deleted rules are skipped.
- `process_rules.py` removes only newly added invalid source rules, and only on a push to `main`. On PRs, or for edits to existing rules, it reports them but keeps them.
- For branch protection, require the check **Rule Syntax Checking Module**.

## 2. Rule Converting

- Converts the changed original rules to Wazuh and saves them as the `converted-rules` artifact.
- The job itself is not skipped when no rules changed, because that would also skip deploy and auto-merge.

## 3. Rule Testing

- Replays the labelled corpus and reports TP / FN / FP per rule.
- Passes its results to the report job as the `corpus-results` artifact.

## 4. Report Generating

- Builds the ATT&CK coverage report (PDF heatmap and Navigator layer).
- Runs even when the corpus replay failed, so a failing PR can still get a report.
- Never fails the workflow.

## 5. Rule Deploying

Runs only on pushes to `main`. Both variants validate and convert **all** rules.

- **Dry run** (`deploy`, default): used when `WAZUH_DEPLOY` is not `true`. Nothing is sent to Wazuh.
- **Real deploy** (`deploy-wazuh`): used when `WAZUH_DEPLOY` is `true`. Sends the bundle to the Wazuh manager in Docker from a self-hosted runner.

## 6. AI Rule Suggesting

- Runs only on pushes to `main`. Pull requests, especially from forks, must never receive the API secret.
- Sends one request per changed source rule.
- A missing API key or a provider failure is a warning and does not block the detection pipeline.
- Candidates are checked with the same logic as original rules: required metadata, UUID, live ATT&CK technique tag and pySigma parsing.
- Candidates are validated one at a time and sorted into `AI_rules/validated/` or `AI_rules/rejected/`.
- Candidates are for review only. They are not converted, tested or deployed until a person moves them into `rules/`.

## Auto-merge

PRs only. Enables squash auto-merge.

## Settings

| Name | Type | Used for |
|---|---|---|
| `OPENROUTER_API_KEY` | secret | AI suggestions |
| `OPENROUTER_MODEL` | variable | AI model choice |
| `ATTACK_VERSION` | variable | ATT&CK version for the report |
| `WAZUH_DEPLOY` | variable | Set to `true` for real deployment |
| `WAZUH_API_URL` | variable | Wazuh API address |
| `WAZUH_API_USER` | secret | Wazuh API login |
| `WAZUH_API_PASSWORD` | secret | Wazuh API login |
| `WAZUH_API_VERIFY_TLS` | variable | TLS verification setting |
