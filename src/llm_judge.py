"""Optional exploitability judging for findings.

If ANTHROPIC_API_KEY is set and the `anthropic` package is installed, each
finding gets a real model call asking it to judge exploitability from the
traced call chain and sink snippet. Otherwise falls back to a static
severity heuristic keyed on sink type — this fallback is what actually ran
for this repo's benchmark, since no key was configured in that environment.
"""

from __future__ import annotations

import os

_SEVERITY = {
    "command-injection": 5,
    "code-injection": 5,
    "sql-injection": 4,
    "path-traversal": 4,
    "path-disclosure": 2,
}

DEFAULT_MODEL = os.environ.get("LLM_JUDGE_MODEL", "claude-haiku-4-5-20251001")


def _heuristic_judge(findings: list[dict]) -> list[dict]:
    judged = []
    for f in findings:
        judged.append(
            {
                **f,
                "confidence": _SEVERITY.get(f["sink_id"], 3),
                "judge": "heuristic (no ANTHROPIC_API_KEY set)",
                "reasoning": (
                    f"Tainted value reaches a {f['sink_id']} sink via "
                    f"{' -> '.join(f['chain'])}; no sanitizer observed in the traced path."
                ),
            }
        )
    return judged


def judge_findings(findings: list[dict]) -> list[dict]:
    api_key = os.environ.get("ANTHROPIC_API_KEY")
    if not api_key:
        return _heuristic_judge(findings)
    try:
        import anthropic
    except ImportError:
        return _heuristic_judge(findings)

    client = anthropic.Anthropic(api_key=api_key)
    judged = []
    for f in findings:
        prompt = (
            f"A static taint analyzer flagged a potential {f['sink_id']} at "
            f"{f['function']} (line {f['lineno']}), reached via the call chain "
            f"{' -> '.join(f['chain'])}. Sink call: `{f['snippet']}`.\n\n"
            "In 2-3 sentences, judge whether this is likely truly exploitable or "
            "a false positive, and give a confidence score 1-5. Reply as "
            "'CONFIDENCE: <n>' on the first line, then your reasoning."
        )
        try:
            resp = client.messages.create(
                model=DEFAULT_MODEL,
                max_tokens=200,
                messages=[{"role": "user", "content": prompt}],
            )
            text = resp.content[0].text if resp.content else ""
        except Exception as exc:  # pragma: no cover - network/API failure path
            judged.append(
                {**f, "confidence": _SEVERITY.get(f["sink_id"], 3), "judge": f"llm-error: {exc}", "reasoning": ""}
            )
            continue

        confidence = _SEVERITY.get(f["sink_id"], 3)
        first_line = text.splitlines()[0] if text else ""
        if first_line.upper().startswith("CONFIDENCE:"):
            try:
                confidence = int(first_line.split(":", 1)[1].strip())
            except ValueError:
                pass
        judged.append({**f, "confidence": confidence, "judge": DEFAULT_MODEL, "reasoning": text})
    return judged
