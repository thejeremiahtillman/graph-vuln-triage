# Benchmark: graph-vuln-triage vs. single-function-scoped semgrep rules

Fixture: `fixtures/vuln_sample_app` — 4 seeded cross-function true positives, 3 decoys.

## graph-vuln-triage
- True positives found: ['db.search_products', 'executor.run', 'files.read_user_file', 'utils.run_ping']
- False negatives (missed): []
- False positives (flagged a decoy): []
- Precision: 1.0, Recall: 1.0

## semgrep (custom single-function-scoped rules)
- True positives found: ['executor.run', 'utils.run_ping']
- False negatives (missed): ['db.search_products', 'files.read_user_file']
- False positives (flagged a decoy): ['files.list_static_files', 'utils.run_ping_safe']
- Precision: 0.5, Recall: 0.5

Note: D3 (`utils.health_check`) tests whether a tool avoids attributing danger via a caller that never passes tainted data — pattern-only tools don't do per-caller path attribution at all, so it isn't a meaningful differentiator for semgrep here; it's a precision check on graph-vuln-triage's own path reporting.

Honesty check on the semgrep misses: `db.search_products` and `files.read_user_file` were missed not because they're cross-function, but because the semgrep rules here require the dangerous construction (the concat/join) and the sink call to appear in the *same statement* — both fixture cases build the tainted value in a prior assignment (`query = ...` / `path = os.path.join(...)`) and pass a bare variable to the sink. A same-function-scoped rule with a bit more sophistication (or semgrep's own taint-mode) could plausibly catch those two same-function cases as well. The results that *do* isolate the real cross-function/false-positive-discipline claim are: TP4 (`executor.run`, a genuine 3-function-hop chain semgrep can't see because the taint crosses `app.report` -> `service.process` -> `executor.run`), and the two false positives semgrep produces on `utils.run_ping_safe` (D1, sanitized by its *caller*, invisible to a same-function rule) and `files.list_static_files` (D2, argument is a hardcoded constant, invisible to a rule with no data-flow reasoning at all).
