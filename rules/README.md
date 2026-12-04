# Detection Rules — README

This directory holds the Sigma-style detection rules used by the
Detection-as-Code pipeline. Every rule here is replayed against the labelled
corpus (`tests/corpus/corpus.jsonl`) by `scripts/fp_check.py` in CI
(`detection-test` job) before it can be merged or deployed to Wazuh.

## File naming

- One file per MITRE ATT&CK technique/sub-technique, named exactly after the
  technique ID: `T<id>.yml` (e.g. `T1003.002.yml`, `T1197.yml`).
- Uppercase `T`, no leading zeros added/removed, lowercase extension `.yml`
  (not `.yaml`). A typo'd name (`t10003.002.yaml`) will not be picked up by
  `scripts/fp_check.py`'s default glob (`rules/*.yml`) and will silently drop
  out of CI coverage — double-check with `git mv` after any rename, and run
  `python3 scripts/fp_check.py rules/<file>` locally to confirm the file is
  found before pushing.

## Required rule structure

```yaml
title: <short description>
id: <uuid>
status: experimental
description: <what this detects and why>
references:
  - https://attack.mitre.org/techniques/<Txxxx>/<xxx>/
author: Group 7 - CAP-07
date: '<YYYY-MM-DD>'
tags:
  - attack.<tactic>          # e.g. attack.persistence
  - attack.t<technique_id>   # e.g. attack.t1547.001 — MUST contain a dot
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    ...
  condition: selection
falsepositives:
  - <known benign cause>
level: <low|medium|high>
```

**`tags` must always include at least one `namespace.tag` pair with a dot** —
a bare tag like `- attack` (no dot) breaks `SigmaRule.from_dict` at CI time
with `SigmaValueError: Sigma tag must start with namespace separated with
dot from remaining tag`. Always include the `attack.t<id>` tag matching the
file name.

## Active rules (12)

| File | Tactic(s) | Technique |
|---|---|---|
| T1003.002.yml | credential-access | OS Credential Dumping: Security Account Manager |
| T1053.005.yml | persistence | Scheduled Task/Job: Scheduled Task |
| T1059.001.yml | execution | Command and Scripting Interpreter: PowerShell |
| T1136.001.yml | persistence | Create Account: Local Account |
| T1197.yml | defense_evasion, persistence | BITS Jobs |
| T1218.003.yml | defense_evasion | System Binary Proxy Execution: CMSTP |
| T1218.004.yml | defense_evasion | System Binary Proxy Execution: InstallUtil |
| T1218.010.yml | defense_evasion | System Binary Proxy Execution: Regsvr32 |
| T1490.yml | impact | Inhibit System Recovery |
| T1546.012.yml | persistence, privilege_escalation | Image File Execution Options Injection |
| T1547.001.yml | persistence, privilege_escalation | Boot or Logon Autostart Execution: Registry Run Keys |
| T1553.004.yml | defense_evasion | Subvert Trust Controls: Install Root Certificate |

## Workflow before pushing a rule change

1. Activate the Python venv with `pysigma` installed:
   ```bash
   source ~/dac_venv/bin/activate
   ```
2. Test the specific rule (or all rules) locally against the corpus:
   ```bash
   python3 scripts/fp_check.py rules/<file>.yml   # one rule
   python3 scripts/fp_check.py                    # all rules
   ```
   Confirm `RESULT: PASS` — 0 FN, 0 FP on ordinary benign events.
3. Push to a feature branch and open a PR, not a direct push to `main`:
   ```bash
   git checkout -b fix/<short-description>
   git push -u origin fix/<short-description>
   gh pr create
   ```
4. Wait for the `detection-test` CI job to confirm the same result before
   requesting merge.
