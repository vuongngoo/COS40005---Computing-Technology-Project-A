# Test Corpus — README

This directory contains labelled Windows Sysmon telemetry used to replay
against the 15 detection rules in CI (`scripts/fp_check.py`), to verify true
positives (TP), false negatives (FN) and false positives (FP) before a rule
change is merged or deployed to Wazuh.

## Collection environment
- Isolated lab: single Windows 10 endpoint with Sysmon, Atomic Red Team at
  `C:\AtomicRedTeam`, custom scripts `attack_15rules.ps1` / `benign_15rules.ps1`.
- Wazuh manager 4.14, single-node Docker (`single-node-wazuh.manager-1`).

## Collection process
1. `<logall_json>yes</logall_json>` enabled on the Wazuh manager (`ossec.conf`),
   manager restarted.
2. **Attack run** — Atomic Red Team techniques executed via `attack_15rules.ps1`
   for all 15 detection rules; at least one attack sample captured per rule.
3. **Benign run** — 3 rounds x 55 steps via `benign_15rules.ps1` (17 steps per
   round are intentionally "lookalike": benign commands that resemble attacks),
   plus ~45 minutes of idle/background activity (normal desktop use, Windows
   Update).
4. One additional benign + attack re-run after rule tuning on T1003.002,
   T1053.005, T1685.005 (narrowed patterns after high FP on lookalike
   commands), and one additional attack-only re-run for T1547.001 (the
   original run captured zero events — it ran before `logall_json` was
   enabled / inside a benign time window).
5. `archives.json` and `alerts.json` exported from the Wazuh manager after
   each run.
6. `logall_json` disabled and the manager restarted once collection was
   complete; confirmed by `archives.json` no longer growing in size.

## Labelling
- Run time windows (UTC) are recorded in `tests/corpus_windows.csv`
  (`kind`, `description`, `StartUTC`, `EndUTC`).
- Attack and lookalike command signatures are defined independently of the
  detection rules in `tests/corpus_labels.yml` (19 attack signatures, 17
  lookalike signatures), so a rule cannot grade itself against its own logic.
- `scripts/make_corpus.py` slices Wazuh-decoded Sysmon Event ID 1
  (process-create) records by these windows and signatures into
  `tests/corpus/corpus.jsonl`.
- Each event carries a `label` field (`attack` or `benign`); benign events
  that intentionally resemble an attack are additionally marked `cls:
  lookalike`.

## Corpus stats
| | Count |
|---|---|
| Total events | 929 |
| Attack | 56 (across 15 techniques; one accepted known miss on T1218.010, marked `expect_miss`) |
| Benign — ordinary | 816 |
| Benign — lookalike | 57 |

## Known limitations
- Single lab endpoint — a 0 FP result here is a lab result, not a production
  guarantee.
- Only Sysmon Event ID 1 (process-create) is covered; rules that match on
  other event types show `NO-DATA` in `fp_check.py` and are not verified by
  this corpus.
- Lookalike commands cannot always be distinguished from true attacks by
  command-line text alone.
- This is a regression gate: it detects previously labelled behaviour, not
  new techniques.

## Usage
```bash
python3 scripts/make_corpus.py      # rebuild corpus.jsonl from raw archives + labels
python3 scripts/fp_check.py         # replay corpus against rules/*.yml, TP/FN/FP per rule
```
