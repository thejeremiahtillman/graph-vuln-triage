from pathlib import Path

from src.analyzer import find_findings, load_project

FIXTURE = Path(__file__).parent.parent / "fixtures" / "vuln_sample_app"

EXPECTED_TRUE_POSITIVES = {
    ("utils.run_ping", "command-injection"),
    ("db.search_products", "sql-injection"),
    ("files.read_user_file", "path-traversal"),
    ("executor.run", "command-injection"),
}

DECOY_FUNCTIONS = {"utils.run_ping_safe", "files.list_static_files", "utils.health_check"}


def _scan():
    project = load_project(FIXTURE)
    return find_findings(project)


def test_finds_all_true_positives():
    findings = _scan()
    found_pairs = {(f["function"], f["sink_id"]) for f in findings}
    assert EXPECTED_TRUE_POSITIVES <= found_pairs


def test_no_decoys_flagged():
    findings = _scan()
    flagged_functions = {f["function"] for f in findings}
    assert not (flagged_functions & DECOY_FUNCTIONS)


def test_no_extra_findings_beyond_expected():
    findings = _scan()
    found_pairs = {(f["function"], f["sink_id"]) for f in findings}
    assert found_pairs == EXPECTED_TRUE_POSITIVES


def test_three_hop_chain_is_traced():
    findings = _scan()
    report_finding = next(f for f in findings if f["function"] == "executor.run")
    assert report_finding["chain"] == ["app.report", "service.process", "executor.run"]
