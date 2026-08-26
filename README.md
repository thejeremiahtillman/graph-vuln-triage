# graph-vuln-triage

A small interprocedural taint analyzer for Python: it traces tainted
values (Flask `request.args`/`form`/`values`/`json`) across function-call
boundaries to find dangerous sinks (command injection, SQL injection, path
traversal, code injection) that single-function-scoped SAST rules miss —
and, just as importantly, avoids flagging code that merely *looks*
dangerous but isn't (sanitized by its caller, or fed a hardcoded
constant).

This is a scoped proof of concept, not a general-purpose SAST tool. See
Limitations below before drawing broader conclusions from it.

## How it works

1. Parse every `.py` file in a target directory with the stdlib `ast`
   module; register top-level functions and their `from X import Y` name
   map (`src/analyzer.py::load_project`).
2. Run a worklist/BFS over `(function, tainted_parameter_names)` pairs.
   Every function is analyzed once with no seeded taint (to find taint
   that *originates* inside it, e.g. a route reading `request.args`), and
   again for every distinct set of tainted parameters that some caller is
   shown to pass it.
3. Per-function analysis is a linear pass that tracks a `local_taint` set
   of variable names, recognizes one sanitizer idiom (`if not
   PATTERN.match(x or ""): return ...`), flags sink hits, and records
   outgoing calls to other project functions that receive a tainted
   argument — which is what re-seeds the worklist and carries taint across
   function boundaries.

## Usage

```bash
pip install -r requirements.txt
python3 cli.py scan fixtures/vuln_sample_app
python3 cli.py scan fixtures/vuln_sample_app --json
```

Set `ANTHROPIC_API_KEY` to have each finding judged for exploitability by
an LLM instead of the static severity heuristic (`src/llm_judge.py`).

## Benchmark

```bash
pip install semgrep
python3 benchmark/run_benchmark.py
```

Compares this tool against a small custom semgrep ruleset
(`benchmark/semgrep-rules.yml`) deliberately scoped to single-function
pattern matching — representative of how a typical SAST rule flags a sink
shape without knowing where its argument came from — on
`fixtures/vuln_sample_app`, whose 4 true positives and 3 false-positive
decoys are documented by hand in
`fixtures/vuln_sample_app/GROUND_TRUTH.md`.

**Actual results from running both tools** (`benchmark/results.md` has the
full writeup, including an honesty check on *why* semgrep missed two
cases — it's not purely the cross-function story):

| | precision | recall | false positives |
|---|---|---|---|
| graph-vuln-triage | 1.0 | 1.0 | none |
| semgrep (single-function rules) | 0.5 | 0.5 | 2 (both decoys it can't reason about) |

The result that isolates the actual claim: semgrep correctly can't see
the 3-function-hop chain (`app.report -> service.process -> executor.run`)
and incorrectly flags both decoys (sanitized-by-caller, and
constant-argument) that a rule with no data-flow reasoning can't tell
apart from the real thing.

## Tests

```bash
pip install pytest
python3 -m pytest tests/ -v
```

## Limitations (read before trusting a result)

- **Python only**, and only **top-level functions** in a **flat directory**
  of modules — no classes/methods, no packages/subpackages.
- **Sources**: only `request.args/form/values/json.get(...)`. No CLI args,
  env vars, file reads, or other frameworks.
- **Sinks**: five hardcoded families (`subprocess.*` with `shell=True`,
  `os.system`, `eval`/`exec`, anything ending in `.execute(...)`, `open`,
  `os.listdir`). Nothing SSRF/deserialization/XSS-shaped is covered.
- **Flow-insensitive-ish**: branches are flattened into one linear taint
  set rather than modeled as alternate states; loops are visited once, not
  run to a fixed point.
- **One sanitizer idiom recognized** (`if not PATTERN.match(x): return`).
  Any other validation style is invisible to it and will be flagged.
- **Positional arguments only** when tracking taint across a call boundary;
  keyword arguments are not mapped to parameters.
- This is a benchmark against **rules written for this repo**, not
  semgrep's full registry or taint-mode — see the honesty note in
  `benchmark/results.md` before citing the precision/recall numbers as a
  general claim about SAST tooling.
