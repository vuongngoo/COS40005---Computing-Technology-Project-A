# tests/ — README

This directory holds everything used to validate detection rules before they
are merged or deployed: the labelling inputs, the generated corpus, and the
replay check that runs in CI.

## Layout

```
tests/
├── corpus_labels.yml     # attack & lookalike command signatures (independent of the rules)
├── corpus_windows.csv    # UTC time windows marking each attack/benign collection run
└── corpus/
    ├── corpus.jsonl      # labelled Sysmon events, generated — see corpus/README.md
    └── README.md         # collection process, corpus stats, limitations
```

## What each file is for

- **`corpus_labels.yml`** — defines, by command-line signature, what counts as
  an `attack` event per technique and what counts as a `lookalike` (a benign
  command that resembles an attack but isn't one). Written independently of
  the detection rules themselves, so a rule can never grade itself against
  its own logic.
- **`corpus_windows.csv`** — one row per collection run: `kind`
  (`attack`/`benign`), a short `description`, and the UTC `StartUTC`/`EndUTC`
  window the run covers. `scripts/make_corpus.py` uses this to slice raw
  Wazuh-decoded telemetry into labelled events.
- **`corpus/`** — the generated, labelled corpus itself (see
  `corpus/README.md` for collection details, stats, and known limitations).
  Events are labelled in place via the `label` field (`attack` / `benign`,
  with `cls: lookalike` on benign events that intentionally resemble an
  attack). This is what `scripts/fp_check.py` replays against every rule in
  `rules/*.yml`.

## How it's used

```bash
# rebuild tests/corpus/corpus.jsonl from raw Wazuh archive exports + the labels above
python3 scripts/make_corpus.py

# replay the corpus against all rules (or one rule) — this is also what CI runs
python3 scripts/fp_check.py
python3 scripts/fp_check.py rules/T1003.002.yml
```

## Adding a new technique

1. Run the attack simulation (and a benign run, if not already covered) on
   the lab endpoint, with `logall_json` enabled on the Wazuh manager.
2. Export the new `archives.json` and add a row to `corpus_windows.csv` for
   the time window of the run.
3. Add the technique's attack (and any lookalike) command signatures to
   `corpus_labels.yml`.
4. Re-run `scripts/make_corpus.py`.
5. Commit the updated `corpus.jsonl` together with the new rule — never a
   rule without matching corpus coverage, or CI will show `NO-DATA` for it.
