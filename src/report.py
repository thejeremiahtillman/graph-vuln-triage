from __future__ import annotations

import json


def to_json(findings: list[dict]) -> str:
    return json.dumps(findings, indent=2)


def to_markdown(findings: list[dict]) -> str:
    if not findings:
        return "No cross-function tainted-path findings.\n"
    lines = [f"# {len(findings)} finding(s)\n"]
    for f in findings:
        lines.append(f"## {f['sink_id']} — `{f['function']}` line {f['lineno']}")
        lines.append(f"- **Chain:** {' -> '.join(f['chain'])}")
        lines.append(f"- **Sink call:** `{f['snippet']}`")
        if "confidence" in f:
            lines.append(f"- **Confidence:** {f['confidence']}/5 ({f.get('judge', 'unknown')})")
        if f.get("reasoning"):
            lines.append(f"- **Reasoning:** {f['reasoning']}")
        lines.append("")
    return "\n".join(lines)
