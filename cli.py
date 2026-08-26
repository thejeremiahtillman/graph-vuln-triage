#!/usr/bin/env python3
import argparse
from pathlib import Path

from src.analyzer import find_findings, load_project
from src.llm_judge import judge_findings
from src.report import to_json, to_markdown


def main() -> None:
    parser = argparse.ArgumentParser(prog="graph-vuln-triage")
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="scan a directory of Python modules for cross-function tainted paths")
    scan_p.add_argument("path")
    scan_p.add_argument("--json", action="store_true")

    args = parser.parse_args()

    if args.command == "scan":
        project = load_project(Path(args.path))
        findings = find_findings(project)
        judged = judge_findings(findings)
        print(to_json(judged) if args.json else to_markdown(judged))


if __name__ == "__main__":
    main()
