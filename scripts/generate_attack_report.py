from __future__ import annotations

import argparse
import datetime as dt
import html
import json
import os
import pathlib
import re
import sys
import textwrap

TECH_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")

# status -> (label, colour, rank). Colours are the fixed good / warning / serious / critical status palette; the label (and the legend / table text) always says what the colour means.
STATUSES = {
    "validated": ("Validated", "#0aac23", 5),
    "noisy": ("Detected, false positives", "#fbb315", 4),
    "partial": ("Partly detected", "#f18a59", 3),
    "missed": ("Missed", "#dc3c3d", 2),
    "no_data": ("Rule, no corpus data", "#c9c9c9", 1),
    "none": ("No rule", "#ffffff", 0),
}
RESULT_STATUSES = {"PASS", "FAIL", "NO-DATA"}
INK, INK_SOFT = "#191919", "#5c5c5c"


class ReportError(Exception):
    """Problem with the input or the environment; printed as ::error:: and exit code 2."""


def sort_key(tid):
    base, _, sub = tid[1:].partition(".")
    return int(base), int(sub or 0)


# ---------------------------------------------------------------------------
# Corpus results (JSON written by the corpus test)
# ---------------------------------------------------------------------------


def classify(tp, positives, fp):
    if positives == 0:
        return "no_data"
    if tp == 0:
        return "missed"
    if tp < positives:
        return "partial"
    return "noisy" if fp else "validated"


def load_results(path):
    try:
        data = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise ReportError(f"cannot read the corpus results {path}: {error}") from None
    try:
        if data["schema_version"] != 1:
            raise ReportError(f"{path} has schema_version {data['schema_version']}; this script reads 1")
        rules = [_check_rule(r) for r in data["rules"]]
        corpus = {k: int(data["corpus"][k]) for k in ("events", "attack", "benign_ordinary", "benign_lookalike")}
        totals = {k: int(data["totals"][k]) for k in ("ordinary_fp", "lookalike_hits")}
        result = data["result"]
    except (KeyError, TypeError, ValueError) as error:
        raise ReportError(f"{path} is not corpus-test JSON (problem with {error}); "
                          "was it written by fp_check.py --json?") from None
    if not rules:
        raise ReportError(f"{path} has no rules")
    if result not in ("PASS", "FAIL") or (result == "FAIL") != any(r["script_status"] == "FAIL" for r in rules):
        raise ReportError(f"result '{result}' does not agree with the rule statuses in {path}")
    return {"result": result, "corpus": corpus, "totals": totals, "rules": rules}


def _check_rule(raw):
    tp, fn, fp, look = (int(raw[k]) for k in ("tp", "fn", "fp", "lookalike"))
    technique, status = raw["technique"], raw["status"]
    if technique is not None and not TECH_RE.match(str(technique)):
        raise ValueError(f"technique '{technique}' of {raw['file']}")
    positives = tp + fn
    expected = "FAIL" if (fn or fp) else ("NO-DATA" if positives == 0 else "PASS")
    if status not in RESULT_STATUSES or status != expected:
        raise ValueError(f"status '{status}' of {raw['file']} (numbers say {expected})")
    gaps = raw.get("known_gaps")
    return {"file": raw["file"], "title": raw.get("title", ""), "technique": technique,
            "wazuh_id": raw.get("wazuh_id"), "tp": tp, "positives": positives, "fn": fn, "fp": fp,
            "lookalike": look, "script_status": status, "status": classify(tp, positives, fp),
            "known_gaps": {"detected": int(gaps["detected"]), "total": int(gaps["total"])} if gaps else None,
            "missed_events": list(raw.get("missed_events", [])),
            "false_positive_events": dict(raw.get("false_positive_events", {}))}


# ---------------------------------------------------------------------------
# ATT&CK data (mitreattack-python)
# ---------------------------------------------------------------------------


def load_attack(version, stix_file, cache_dir):
    """Return (MitreAttackData, version label, stix path). Without --attack-data the release is
    downloaded once (hash-checked by the library) into cache_dir/v<version>/."""
    try:
        from mitreattack import download_stix, release_info
        from mitreattack.stix20 import MitreAttackData
    except ImportError:
        raise ReportError("mitreattack-python is not installed: pip install mitreattack-python") from None
    if stix_file:
        path = pathlib.Path(stix_file)
        if not path.is_file():
            raise ReportError(f"ATT&CK data file not found: {path}")
        label = release_info.get_attack_version("enterprise-attack", "2.0", stix_file=str(path)) or "custom"
    else:
        label = version or release_info.LATEST_VERSION
        path = pathlib.Path(cache_dir) / f"v{label}" / "enterprise-attack.json"
        if not path.exists():
            try:
                download_stix.download_domains(["enterprise"], str(cache_dir), False, "2.0", [label])
            except Exception as error:  # network, hash or disk problems all mean the same to the user
                raise ReportError(f"cannot download ATT&CK {label}: {error}. Download it once and pass "
                                  "the file with --attack-data.") from None
            if not path.exists():
                raise ReportError(f"ATT&CK version '{label}' is not a known release; "
                                  f"the newest this library knows is {release_info.LATEST_VERSION}")
    if not path.is_file():
        raise ReportError(f"ATT&CK data file not found: {path}")
    try:
        return MitreAttackData(str(path)), str(label), path
    except Exception as error:
        raise ReportError(f"cannot read the ATT&CK data in {path}: {error}") from None


def lookup(data, tid):
    """Name, tactics, status and replacement of a technique ID, or None if the ID does not exist."""
    obj = data.get_object_by_attack_id(tid, "attack-pattern")
    if obj is None:
        return None
    revoked = bool(getattr(obj, "revoked", False))
    deprecated = bool(getattr(obj, "x_mitre_deprecated", False))
    replaced_by = []
    if revoked:
        target = data.get_revoking_object(obj.id)
        if target is not None and data.get_attack_id(target.id):
            replaced_by = [data.get_attack_id(target.id)]
    tactics = [] if revoked else [t.x_mitre_shortname for t in data.get_tactics_by_technique(obj.id)]
    return {"name": obj.name, "attack_status": "revoked" if revoked else ("deprecated" if deprecated else "active"),
            "replaced_by": replaced_by, "tactics": tactics}


# ---------------------------------------------------------------------------
# Coverage dataset
# ---------------------------------------------------------------------------


def build_coverage(results, data, attack_version, generated_at):
    by_tech = {}
    for rule in results["rules"]:
        if rule["technique"]:
            by_tech.setdefault(rule["technique"], []).append(rule)

    techniques, problems = {}, {"revoked_or_deprecated": [], "unknown": []}
    for tid in sorted(by_tech, key=sort_key):
        rules = by_tech[tid]
        ref = lookup(data, tid)
        best = max(rules, key=lambda r: STATUSES[r["status"]][2])
        gaps = [r["known_gaps"] for r in rules if r["known_gaps"]]
        techniques[tid] = {
            "name": ref["name"] if ref else None,
            "attack_status": ref["attack_status"] if ref else "unknown",
            "replaced_by": ref["replaced_by"] if ref else [],
            "tactics": ref["tactics"] if ref else [],
            "status": best["status"],
            "attack_events_detected": best["tp"], "attack_events": best["positives"],
            "false_positives": sum(r["fp"] for r in rules),
            "known_gaps": {"detected": sum(g["detected"] for g in gaps), "total": sum(g["total"] for g in gaps)},
            "rules": [{"file": r["file"], "wazuh_id": r["wazuh_id"], "tp": r["tp"], "positives": r["positives"],
                       "fp": r["fp"], "status": r["status"]} for r in rules],
        }
        if ref is None:
            problems["unknown"].append(tid)
        elif ref["attack_status"] != "active":
            problems["revoked_or_deprecated"].append({"id": tid, "status": ref["attack_status"],
                                                      "replaced_by": ref["replaced_by"]})
    counts = {s: sum(1 for t in techniques.values() if t["status"] == s) for s in STATUSES if s != "none"}
    failures = [{"kind": "FN", "file": r["file"], "text": e} for r in results["rules"] for e in r["missed_events"]]
    failures += [{"kind": "FP", "file": r["file"], "text": e, "count": n}
                 for r in results["rules"] for e, n in r["false_positive_events"].items()]
    return {
        "schema_version": 1,
        "generated_at": generated_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "attack": {"domain": "enterprise-attack", "version": attack_version},
        "corpus": results["corpus"], "corpus_test_result": results["result"],
        "totals": {"techniques_with_rules": len(techniques), "by_status": counts,
                   "ordinary_false_positives": results["totals"]["ordinary_fp"],
                   "lookalike_hits": results["totals"]["lookalike_hits"],
                   "rules_without_technique": [r["file"] for r in results["rules"] if not r["technique"]]},
        "problems": problems, "failures": failures, "techniques": techniques,
    }


def technique_rows(coverage):
    """Per-technique table rows, worst status first, then by technique number."""
    rows = sorted(coverage["techniques"].items(),
                  key=lambda kv: (STATUSES[kv[1]["status"]][2], sort_key(kv[0])))
    return [(tid, t) for tid, t in rows]


# ---------------------------------------------------------------------------
# Navigator layer + matrix SVG (mitreattack-python)
# ---------------------------------------------------------------------------


def build_layer(coverage, data):
    """ATT&CK Navigator layer (dict). Sub-technique results are drawn expanded under their parent;
    the library only expands a parent for the tactics it is listed under, so each such parent
    gets one entry per tactic."""
    entries, parents = [], {}
    for tid, rec in coverage["techniques"].items():
        if rec["attack_status"] != "active":
            continue  # revoked / deprecated / unknown techniques are not in the matrix
        label, color, _ = STATUSES[rec["status"]]
        comment = (f"{label}: {rec['attack_events_detected']}/{rec['attack_events']} attack events detected, "
                   f"{rec['false_positives']} false positives; rules: "
                   + ", ".join(r["file"] for r in rec["rules"]))
        entries.append({"techniqueID": tid, "color": color, "comment": comment, "enabled": True})
        if "." in tid:
            parents.setdefault(tid.split(".")[0], True)
    colored = {e["techniqueID"]: e for e in entries}
    for parent in parents:
        ref = lookup(data, parent)
        if ref is None or ref["attack_status"] != "active":
            continue
        base = colored.pop(parent, None)
        entries = [e for e in entries if e["techniqueID"] != parent]
        for tactic in ref["tactics"]:
            entry = {"techniqueID": parent, "tactic": tactic, "showSubtechniques": True, "enabled": True}
            if base:
                entry.update(color=base["color"], comment=base["comment"])
            entries.append(entry)
    present = {r["status"] for r in coverage["techniques"].values()}
    return {
        "name": "Detection rule coverage (corpus test)",
        "versions": {"attack": coverage["attack"]["version"].split(".")[0], "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": f"Corpus test result: {coverage['corpus_test_result']}. Generated {coverage['generated_at']}.",
        "techniques": entries,
        "legendItems": [{"label": STATUSES[s][0], "color": STATUSES[s][1]}
                        for s in ("validated", "noisy", "partial", "missed", "no_data") if s in present],
        "layout": {"layout": "flat", "showName": True, "showID": False},
        "hideDisabled": False,
    }


# ---------------------------------------------------------------------------
# Heatmap (own SVG): one column per tactic, one full-width row per technique
# ---------------------------------------------------------------------------

PAGE_W, MAX_H, HEAD_H, PAD, GAP = 1500.0, 900.0, 30.0, 3.0, 2.0
FONT_SIZES = (12, 11, 10, 9, 8.5, 8, 7.5, 7, 6.5, 6, 5.5, 5)   # one size is used for the whole heatmap
LINE = 1.2                                           # line height / font size
CHAR_W = 0.58  # average glyph width / font size for the sans-serif the PDF falls back to (a little generous)
WHITE_TEXT = {"missed"}  # the red needs white text; every other fill takes the dark ink
GROUP = {"validated": 0, "noisy": 0, "partial": 0, "missed": 0, "no_data": 1, "none": 2}


def matrix_tactics(data):
    matrix = data.get_matrices(remove_revoked_deprecated=True)[0]
    return [t for t in (data.get_object_by_stix_id(ref) for ref in matrix.tactic_refs) if t]


def block_status(items):
    """Worst status among the tested techniques inside a block (a parent with one validated and one
    missed sub-technique shows as missed); no_data only when nothing in it was tested."""
    statuses = [i["status"] for i in items]
    tested = [s for s in statuses if s not in ("no_data", "none")]
    if tested:
        return min(tested, key=lambda s: STATUSES[s][2])
    return "no_data" if statuses else "none"


def build_blocks(coverage, data):
    """One column per tactic (kill-chain order). Each column lists its parent techniques with the
    techniques that have a rule first, then those with a rule but no corpus data, then the rest
    (alphabetical inside each group). Sub-techniques with rules are listed inside their parent."""
    by_parent = {}
    for tid, rec in coverage["techniques"].items():
        if rec["attack_status"] == "active":
            by_parent.setdefault(tid.split(".")[0], []).append((tid, rec))
    columns = []
    for tactic in matrix_tactics(data):
        blocks = []
        for obj in data.get_techniques_by_tactic(tactic.x_mitre_shortname, "enterprise-attack",
                                                 remove_revoked_deprecated=True):
            if getattr(obj, "x_mitre_is_subtechnique", False):
                continue
            tid = data.get_attack_id(obj.id)
            items = [{"id": i, "name": r["name"], "status": r["status"],
                      "detected": r["attack_events_detected"], "total": r["attack_events"]}
                     for i, r in sorted(by_parent.get(tid, []), key=lambda kv: sort_key(kv[0]))]
            blocks.append({"id": tid, "name": obj.name, "status": block_status(items), "items": items})
        blocks.sort(key=lambda b: (GROUP[b["status"]], b["name"].lower()))
        columns.append({"tactic": tactic.name, "blocks": blocks})
    return columns


def _wrap(text, width_px, size):
    """Lines that fit width_px at this font size without breaking a word, or None if a word is too long."""
    chars = int(width_px / (size * CHAR_W))
    if chars < 3 or any(len(word) > chars for word in text.split()):
        return None
    return textwrap.wrap(text, chars, break_long_words=False) or [""]


def _block_parts(block, detail):
    """Text lines of a block as (text, bold, chip colour). detail 2 = names, 1 = IDs only, 0 = ID only."""
    if detail == 0:
        return [(block["id"], False, None)]
    parts = [(block["name"], bool(block["items"]), None)]
    for i in block["items"]:
        count = f"{i['detected']}/{i['total']}" if i["total"] else "no corpus data"
        if i["id"] == block["id"]:
            label = f"{count} detected" if i["total"] else count
        else:
            label = f"{i['id']} {i['name']}  {count}" if detail == 2 else f"{i['id']}  {count}"
        parts.append((label, False, STATUSES[i["status"]][1] if i["status"] != block["status"] else None))
    return parts


def _stretch(plan, height):
    """Give every column the same bottom edge: the spare height of a short column is shared out
    evenly between its rows, so the page is filled top to bottom (the font size does not change)."""
    out = []
    for rows in plan:
        if not rows:
            out.append(rows)
            continue
        extra = (height - rows[-1][2] - rows[-1][3]) / len(rows)
        out.append([(b, lines, y + k * extra, h + extra) for k, (b, lines, y, h) in enumerate(rows)])
    return out


def plan_layout(columns, width=PAGE_W, max_height=MAX_H):
    """Pick ONE font size for the whole heatmap: the biggest at which the tallest column fits on the
    page, with every word whole. Returns (size, col_w, rows per column, height)."""
    col_w = width / len(columns)
    for detail, sizes in ((2, FONT_SIZES[:-3]), (1, FONT_SIZES), (0, FONT_SIZES[-1:])):
        for size in sizes:
            plan, tallest = [], 0.0
            for col in columns:
                rows, y = [], HEAD_H
                for block in col["blocks"]:
                    lines = []
                    for text, bold, chip in _block_parts(block, detail):
                        indent = 9 if chip else 0
                        wrapped = _wrap(text, col_w - GAP - 2 * PAD - indent, size)
                        if wrapped is None:
                            break
                        lines += [(t, bold, chip if k == 0 else None, indent) for k, t in enumerate(wrapped)]
                    else:
                        h = len(lines) * size * LINE + 2 * PAD
                        rows.append((block, lines, y, h))
                        y += h
                        continue
                    break  # a word does not fit at this size
                else:
                    plan.append(rows)
                    tallest = max(tallest, y)
                    continue
                break
            else:
                if tallest <= max_height:
                    return size, col_w, _stretch(plan, tallest), tallest
    raise ReportError("the heatmap does not fit on a page even at the smallest font; split the matrix")


def render_matrix_svg(columns, width=PAGE_W, max_height=MAX_H):
    e = html.escape
    size, col_w, plan, height = plan_layout(columns, width, max_height)
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width:g} {height:.1f}" '
           f'font-family="Liberation Sans, Arial, Helvetica, sans-serif" font-size="{size}">']
    for k, (col, rows) in enumerate(zip(columns, plan)):
        x = k * col_w
        out.append(f'<rect x="{x + GAP / 2:.1f}" y="0" width="{col_w - GAP:.1f}" height="{HEAD_H - GAP}" fill="{INK}"/>')
        title = _wrap(col["tactic"], col_w - GAP - 2 * PAD, size) or [col["tactic"]]
        for j, line in enumerate(title[:2]):
            out.append(f'<text x="{x + col_w / 2:.1f}" y="{PAD + size + j * size * LINE:.1f}" font-weight="bold" '
                       f'text-anchor="middle" fill="#fff">{e(line)}</text>')
        for block, lines, y, h in rows:
            fill = STATUSES[block["status"]][1]
            ink = "#ffffff" if block["status"] in WHITE_TEXT else (INK if block["status"] != "none" else INK_SOFT)
            edge = "#d0d0d0" if block["status"] == "none" else "#ffffff"
            tip = block["id"] + " " + block["name"] + "".join(
                f"\n{i['id']} {i['name']}: {STATUSES[i['status']][0]}, {i['detected']}/{i['total']}"
                for i in block["items"])
            out.append(f'<g><title>{e(tip)}</title><rect x="{x + GAP / 2:.1f}" y="{y + GAP / 2:.1f}" '
                       f'width="{col_w - GAP:.1f}" height="{h - GAP:.1f}" fill="{fill}" stroke="{edge}" stroke-width="0.6"/>')
            ty = y + (h - len(lines) * size * LINE) / 2 + size * 0.85  # text centred in its block
            for text, bold, chip, indent in lines:
                if chip:
                    out.append(f'<rect x="{x + GAP / 2 + PAD:.1f}" y="{ty - size * 0.8:.1f}" width="{size * 0.8:.1f}" '
                               f'height="{size * 0.8:.1f}" fill="{chip}" stroke="#191919" stroke-width="0.4"/>')
                weight = ' font-weight="bold"' if bold else ""
                out.append(f'<text x="{x + GAP / 2 + PAD + indent:.1f}" y="{ty:.1f}" fill="{ink}"{weight}>{e(text)}</text>')
                ty += size * LINE
            out.append("</g>")
    out.append("</svg>")
    return "\n".join(out)


# ---------------------------------------------------------------------------
# HTML / PDF / Markdown
# ---------------------------------------------------------------------------

CSS = """
@page { size: A3 landscape; margin: 12mm; }
body { font-family: sans-serif; color: #191919; font-size: 10pt; }
h1 { font-size: 20pt; margin: 0 0 4pt; } h2 { font-size: 13pt; margin: 18pt 0 6pt; }
.meta { color: #5c5c5c; margin: 0 0 8pt; } .note { color: #5c5c5c; font-size: 8.5pt; margin: 4pt 0 8pt; }
svg { display: block; width: 100%; height: auto; max-height: 8.9in; }
table { border-collapse: collapse; width: 100%; font-size: 9pt; }
th { text-align: left; border-bottom: 1.5px solid #191919; padding: 3pt 6pt; }
td { border-bottom: 0.5px solid #d9d9d9; padding: 3pt 6pt; vertical-align: top; }
.chip { display: inline-block; width: 9pt; height: 9pt; border: 0.5px solid #8a8a8a; margin-right: 5pt; vertical-align: -1pt; }
tr { page-break-inside: avoid; } .pb { page-break-before: always; }
"""


def render_html(coverage, svg_text):
    e = html.escape
    c, by = coverage["corpus"], coverage["totals"]["by_status"]
    chip = lambda s: f'<span class="chip" style="background:{STATUSES[s][1]}"></span>{e(STATUSES[s][0])}'  # noqa: E731
    parts = [
        f"<!doctype html><html><head><meta charset='utf-8'><title>ATT&amp;CK coverage</title><style>{CSS}</style></head><body>",
        "<h1>ATT&amp;CK coverage of the detection rules</h1>",
        f"<p class='meta'>Tested against a labelled corpus of {c['events']} events ({c['attack']} attack, "
        f"{c['benign_ordinary']} benign, {c['benign_lookalike']} look-alike). ATT&amp;CK enterprise "
        f"v{e(coverage['attack']['version'])}. Corpus test: {e(coverage['corpus_test_result'])}. "
        f"Generated {e(coverage['generated_at'])}.</p>",
        "<p class='note'>Validated = every labelled attack event in the corpus is detected and there is no false positive; "
        "it says nothing about attacks the corpus does not contain. Within each tactic, techniques "
        "with rules come first; pale blocks have no rule. Sub-techniques are listed inside their parent block, "
        "and the block takes the worst status of the techniques inside it.</p>",
        f"<p>{' &nbsp; '.join(chip(s) + f' ({by[s]})' for s in by)}</p>",
        svg_text,
        "<h2 class='pb'>Techniques with rules (worst first)</h2>",
        "<table><thead><tr><th>Technique</th><th>Name</th><th>Tactics</th><th>Rule file(s)</th>"
        "<th>Detected</th><th>FP</th><th>Known gaps</th><th>Status</th></tr></thead><tbody>",
    ]
    for tid, t in technique_rows(coverage):
        g = t["known_gaps"]
        gaps = f"{g['detected']}/{g['total']}" if g["total"] else "-"
        parts.append(
            f"<tr><td>{e(tid)}</td><td>{e(t['name'] or '(unknown to this ATT&CK version)')}</td>"
            f"<td>{e(', '.join(t['tactics']) or '-')}</td><td>{e(', '.join(r['file'] for r in t['rules']))}</td>"
            f"<td>{t['attack_events_detected']}/{t['attack_events']}</td><td>{t['false_positives']}</td>"
            f"<td>{gaps}</td><td>{chip(t['status'])}</td></tr>")
    parts.append("</tbody></table><p class='note'>Detected = labelled attack events detected / total. FP = false "
                 "positives on ordinary benign events. Known gaps = evasions marked expect_miss that the rule "
                 "detects / total.</p>")
    if coverage["failures"]:
        parts.append("<h2>What failed in the corpus test</h2><table><thead><tr><th>Kind</th><th>Rule file</th>"
                     "<th>Event</th></tr></thead><tbody>")
        for f in coverage["failures"]:
            kind = "missed attack" if f["kind"] == "FN" else f"false positive x{f['count']}"
            parts.append(f"<tr><td>{kind}</td><td>{e(f['file'])}</td><td><code>{e(f['text'])}</code></td></tr>")
        parts.append("</tbody></table>")
    attention = []
    v = coverage["attack"]["version"]
    for item in coverage["problems"]["revoked_or_deprecated"]:
        repl = f", replaced by {', '.join(item['replaced_by'])}" if item["replaced_by"] else ""
        attention.append((item["id"], f"{item['status']} in ATT&CK v{v}{repl}; not drawn in the matrix"))
    attention += [(t, f"does not exist in ATT&CK v{v}; not drawn in the matrix") for t in coverage["problems"]["unknown"]]
    attention += [(f, "rule has no attack.tNNNN tag; not in the matrix") for f in coverage["totals"]["rules_without_technique"]]
    if attention:
        parts.append("<h2>Items needing attention</h2><table><thead><tr><th>ID / file</th><th>Problem</th></tr></thead><tbody>")
        parts += [f"<tr><td>{e(a)}</td><td>{e(b)}</td></tr>" for a, b in attention]
        parts.append("</tbody></table>")
    parts.append("</body></html>")
    return "\n".join(parts)


def markdown_summary(coverage):
    by, c = coverage["totals"]["by_status"], coverage["corpus"]
    tested = sum(by[k] for k in ("validated", "noisy", "partial", "missed"))
    lines = [
        "### ATT&CK coverage (corpus test)",
        f"- Corpus: **{c['events']}** events (attack {c['attack']}, benign {c['benign_ordinary']}, "
        f"lookalike {c['benign_lookalike']}); ATT&CK **v{coverage['attack']['version']}**; "
        f"corpus test result **{coverage['corpus_test_result']}**",
        f"- Techniques with a rule: **{coverage['totals']['techniques_with_rules']}**, "
        f"of which tested in the corpus: **{tested}**",
        "", "| Status | Techniques |", "|---|---|",
        *[f"| {STATUSES[k][0]} | {by[k]} |" for k in ("validated", "noisy", "partial", "missed", "no_data")],
    ]
    weak = [(t, r) for t, r in technique_rows(coverage) if r["status"] in ("partial", "missed", "noisy")]
    if weak:
        lines += ["", "| Technique | Name | Status | Detected | FP | Known gaps |", "|---|---|---|---|---|---|"]
        for tid, r in weak:
            g = r["known_gaps"]
            lines.append(f"| {tid} | {r['name'] or '?'} | {STATUSES[r['status']][0]} | "
                         f"{r['attack_events_detected']}/{r['attack_events']} | {r['false_positives']} | "
                         f"{g['detected']}/{g['total']} |")
    for item in coverage["problems"]["revoked_or_deprecated"]:
        repl = f" (replaced by {', '.join(item['replaced_by'])})" if item["replaced_by"] else ""
        lines.append(f"- `{item['id']}` is {item['status']} in this ATT&CK version{repl}")
    lines += [f"- `{t}` does not exist in this ATT&CK version" for t in coverage["problems"]["unknown"]]
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser():
    p = argparse.ArgumentParser(description="ATT&CK coverage report from the corpus test JSON.")
    p.add_argument("--results", required=True, metavar="FILE", help="JSON written by fp_check.py --json")
    p.add_argument("--attack-version", help="ATT&CK release, e.g. 16.1 (default: newest the library knows)")
    p.add_argument("--attack-data", metavar="FILE", help="use this enterprise-attack STIX 2.0 file instead")
    p.add_argument("--cache-dir", default="out/cache")
    p.add_argument("--out-dir", default="out/report")
    p.add_argument("--no-pdf", action="store_true", help="skip the PDF (HTML, SVG, layer and JSON are still written)")
    p.add_argument("--now", help=argparse.SUPPRESS)
    return p


def run(args):
    results = load_results(args.results)
    data, version, _ = load_attack(args.attack_version, args.attack_data, args.cache_dir)
    now = dt.datetime.fromisoformat(args.now.replace("Z", "+00:00")) if args.now else dt.datetime.now(dt.timezone.utc)
    coverage = build_coverage(results, data, version, now)
    layer = build_layer(coverage, data)

    out = pathlib.Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "attack_coverage.json").write_text(json.dumps(coverage, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (out / "attack_layer.json").write_text(json.dumps(layer, indent=2) + "\n", encoding="utf-8")
    svg_text = render_matrix_svg(build_blocks(coverage, data))
    (out / "attack_matrix.svg").write_text(svg_text, encoding="utf-8")
    page = render_html(coverage, svg_text)
    (out / "attack_coverage.html").write_text(page, encoding="utf-8")
    written = ["attack_coverage.html", "attack_matrix.svg", "attack_layer.json", "attack_coverage.json"]
    if not args.no_pdf:
        try:
            import logging
            import weasyprint
            logging.getLogger("weasyprint").setLevel(logging.ERROR)  # it warns about every SVG style attribute
            logging.getLogger("fontTools").setLevel(logging.ERROR)
            weasyprint.HTML(string=page, base_url=str(out)).write_pdf(str(out / "attack_coverage.pdf"))
        except ImportError:
            raise ReportError("weasyprint is not installed: pip install weasyprint (or use --no-pdf)") from None
        written.insert(0, "attack_coverage.pdf")

    by = coverage["totals"]["by_status"]
    print(f"Corpus test: {results['result']}; ATT&CK v{version}; "
          f"{coverage['totals']['techniques_with_rules']} techniques with rules")
    print("  " + ", ".join(f"{STATUSES[k][0]} {v}" for k, v in by.items()))
    for item in coverage["problems"]["revoked_or_deprecated"]:
        print(f"::warning::{item['id']} is {item['status']} in ATT&CK {version}"
              + (f" (replaced by {', '.join(item['replaced_by'])})" if item["replaced_by"] else "")
              + "; left out of the matrix")
    for tid in coverage["problems"]["unknown"]:
        print(f"::warning::{tid} does not exist in ATT&CK {version}; left out of the matrix")
    for name in coverage["totals"]["rules_without_technique"]:
        print(f"::warning file={name}::rule has no technique tag; left out of the matrix")
    print("Wrote " + ", ".join(str(out / name) for name in written))
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as handle:
            handle.write(markdown_summary(coverage))
    return 0


def main(argv=None):
    try:
        return run(build_parser().parse_args(argv))
    except ReportError as error:
        print(f"::error::{error}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
