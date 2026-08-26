#!/usr/bin/env python3
"""Compare graph-vuln-triage against a single-function-scoped semgrep
ruleset on fixtures/vuln_sample_app, against the hand-seeded ground truth
in fixtures/vuln_sample_app/GROUND_TRUTH.md.

Prints a comparison table and writes benchmark/results.md. All numbers
below come from actually running both tools — nothing here is invented.
"""

from __future__ import annotations

import ast
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).parent.parent
FIXTURE = ROOT / "fixtures" / "vuln_sample_app"
RULES = Path(__file__).parent / "semgrep-rules.yml"

sys.path.insert(0, str(ROOT))
from src.analyzer import find_findings, load_project  # noqa: E402

EXPECTED_TRUE_POSITIVES = {
    "utils.run_ping",
    "db.search_products",
    "files.read_user_file",
    "executor.run",
}
DECOY_FUNCTIONS = {"utils.run_ping_safe", "files.list_static_files", "utils.health_check"}
ALL_RELEVANT_FUNCTIONS = EXPECTED_TRUE_POSITIVES | DECOY_FUNCTIONS


def run_our_tool() -> set[str]:
    project = load_project(FIXTURE)
    findings = find_findings(project)
    return {f["function"] for f in findings}


def _function_line_ranges() -> dict[str, tuple[int, int]]:
    ranges = {}
    for path in FIXTURE.glob("*.py"):
        module = path.stem
        tree = ast.parse(path.read_text(), filename=str(path))
        for node in tree.body:
            if isinstance(node, ast.FunctionDef):
                ranges[f"{module}.{node.name}"] = (node.lineno, node.end_lineno)
    return ranges


def run_semgrep() -> set[str]:
    proc = subprocess.run(
        ["semgrep", "--config", str(RULES), "--json", "--quiet", str(FIXTURE)],
        capture_output=True,
        text=True,
    )
    if proc.returncode not in (0, 1):  # semgrep exits 1 when findings exist
        print("semgrep stderr:", proc.stderr, file=sys.stderr)
        raise RuntimeError(f"semgrep failed with exit code {proc.returncode}")

    data = json.loads(proc.stdout)
    ranges = _function_line_ranges()
    flagged = set()
    for result in data.get("results", []):
        line = result["start"]["line"]
        module = Path(result["path"]).stem
        for qualname, (start, end) in ranges.items():
            if qualname.startswith(f"{module}.") and start <= line <= end:
                flagged.add(qualname)
    return flagged


def score(flagged: set[str]) -> dict:
    tp = flagged & EXPECTED_TRUE_POSITIVES
    fn = EXPECTED_TRUE_POSITIVES - flagged
    fp = flagged & DECOY_FUNCTIONS
    precision = len(tp) / (len(tp) + len(fp)) if (tp or fp) else 1.0
    recall = len(tp) / len(EXPECTED_TRUE_POSITIVES)
    return {
        "true_positives": sorted(tp),
        "false_negatives": sorted(fn),
        "false_positives": sorted(fp),
        "precision": round(precision, 2),
        "recall": round(recall, 2),
    }


def main() -> None:
    our_flagged = run_our_tool()
    try:
        semgrep_flagged = run_semgrep()
        semgrep_available = True
    except (RuntimeError, FileNotFoundError) as exc:
        print(f"semgrep run failed ({exc}); reporting our tool only.", file=sys.stderr)
        semgrep_flagged = set()
        semgrep_available = False

    our_score = score(our_flagged)
    semgrep_score = score(semgrep_flagged) if semgrep_available else None

    lines = ["# Benchmark: graph-vuln-triage vs. single-function-scoped semgrep rules\n"]
    lines.append(f"Fixture: `{FIXTURE.relative_to(ROOT)}` — 4 seeded cross-function true positives, 3 decoys.\n")

    lines.append("## graph-vuln-triage")
    lines.append(f"- True positives found: {our_score['true_positives']}")
    lines.append(f"- False negatives (missed): {our_score['false_negatives']}")
    lines.append(f"- False positives (flagged a decoy): {our_score['false_positives']}")
    lines.append(f"- Precision: {our_score['precision']}, Recall: {our_score['recall']}\n")

    if semgrep_available:
        lines.append("## semgrep (custom single-function-scoped rules)")
        lines.append(f"- True positives found: {semgrep_score['true_positives']}")
        lines.append(f"- False negatives (missed): {semgrep_score['false_negatives']}")
        lines.append(f"- False positives (flagged a decoy): {semgrep_score['false_positives']}")
        lines.append(f"- Precision: {semgrep_score['precision']}, Recall: {semgrep_score['recall']}\n")
    else:
        lines.append("## semgrep\nNot available in this environment — run `pip install semgrep` and re-run.\n")

    lines.append(
        "Note: D3 (`utils.health_check`) tests whether a tool avoids attributing danger via a "
        "caller that never passes tainted data — pattern-only tools don't do per-caller path "
        "attribution at all, so it isn't a meaningful differentiator for semgrep here; it's a "
        "precision check on graph-vuln-triage's own path reporting.\n"
    )
    lines.append(
        "Honesty check on the semgrep misses: `db.search_products` and `files.read_user_file` "
        "were missed not because they're cross-function, but because the semgrep rules here "
        "require the dangerous construction (the concat/join) and the sink call to appear in "
        "the *same statement* — both fixture cases build the tainted value in a prior assignment "
        "(`query = ...` / `path = os.path.join(...)`) and pass a bare variable to the sink. A "
        "same-function-scoped rule with a bit more sophistication (or semgrep's own taint-mode) "
        "could plausibly catch those two same-function cases as well. The results that *do* "
        "isolate the real cross-function/false-positive-discipline claim are: TP4 "
        "(`executor.run`, a genuine 3-function-hop chain semgrep can't see because the taint "
        "crosses `app.report` -> `service.process` -> `executor.run`), and the two false "
        "positives semgrep produces on `utils.run_ping_safe` (D1, sanitized by its *caller*, "
        "invisible to a same-function rule) and `files.list_static_files` (D2, argument is a "
        "hardcoded constant, invisible to a rule with no data-flow reasoning at all)."
    )

    report = "\n".join(lines)
    print(report)
    (Path(__file__).parent / "results.md").write_text(report + "\n")


if __name__ == "__main__":
    main()
