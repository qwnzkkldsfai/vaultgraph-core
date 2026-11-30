"""Unit & integration tests for MIT Open-Core `vaultgraph-core`."""

from __future__ import annotations

import io
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from vaultgraph_core.cli import main  # noqa: E402
from vaultgraph_core.eval_harness import evaluate_sample_queries  # noqa: E402
from vaultgraph_core.license_guard import audit_directory  # noqa: E402
from vaultgraph_core.mcp_server import handle_mcp_request, run_mcp_stdio_server  # noqa: E402
from vaultgraph_core.sample_store import SampleGraphStore  # noqa: E402


def test_clean_repo_license_audit_and_violation_detection(tmp_path: Path) -> None:
    rep = audit_directory(ROOT, check_installed=False)
    assert rep.passed is True
    assert rep.scanned_files >= 5
    assert rep.violations == []

    dirty_pkg = tmp_path / "dirty"
    dirty_pkg.mkdir()
    (dirty_pkg / "bad_reader.py").write_text("import fitz\nimport pymupdf4llm\n", encoding="utf-8")
    (dirty_pkg / "requirements.txt").write_text("marker-pdf>=1.0.0\nollama>=0.4.0\n", encoding="utf-8")
    bad = audit_directory(dirty_pkg, check_installed=False)
    assert bad.passed is False
    pkgs = {v.package.lower() for v in bad.violations}
    assert {"fitz", "pymupdf4llm", "marker-pdf"}.issubset(pkgs)


def test_sample_eval_shows_positive_graph_rrf_gain() -> None:
    report = evaluate_sample_queries()
    assert report["query_count"] == 6
    summary = report["summary"]
    assert summary["hybrid_coverage_at_k"] > summary["baseline_coverage_at_k"]
    assert summary["coverage_delta_pp"] > 0.0
    assert summary["api_spend_usd"] == 0.0


def test_cli_commands_and_non_sample_upgrade_gate(capsys) -> None:
    assert main(["self-check"]) == 0
    out_sc = capsys.readouterr().out
    assert "[VAULTGRAPH_CORE_SELF_CHECK] OK" in out_sc

    assert main(["doctor"]) == 0
    doc_payload = json.loads(capsys.readouterr().out)
    assert doc_payload["project_license_clean"] is True
    assert doc_payload["license_audit_passed"] is True

    assert main(["eval", "--golden", "--corpus", "sample"]) == 0
    ev_payload = json.loads(capsys.readouterr().out)
    assert ev_payload["summary"]["coverage_delta_pp"] > 0.0

    assert main(["eval", "--corpus", "appsec-7-frameworks"]) == 2
    up_payload = json.loads(capsys.readouterr().out)
    assert "upgrade_hint" in up_payload


def test_mcp_stdio_roundtrip() -> None:
    store = SampleGraphStore()
    req_stream = io.StringIO(
        "\n".join(
            [
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"}),
                json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
                json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {"name": "vg_graph_neighbors", "arguments": {"entity": "CWE-89"}},
                    }
                ),
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 4,
                        "method": "tools/call",
                        "params": {
                            "name": "vg_query",
                            "arguments": {"query": "adapter backdoor cryptographic hashing", "top_k": 2},
                        },
                    }
                ),
            ]
        )
        + "\n"
    )
    out_stream = io.StringIO()
    rc = run_mcp_stdio_server(store, stdin=req_stream, stdout=out_stream)
    assert rc == 0
    responses = [json.loads(line) for line in out_stream.getvalue().strip().splitlines()]
    assert len(responses) == 4
    assert responses[0]["result"]["serverInfo"]["name"] == "vaultgraph-core"
    assert len(responses[1]["result"]["tools"]) == 3
    nb = json.loads(responses[2]["result"]["content"][0]["text"])
    assert "INPUT_VALIDATION" in nb["neighbors"]
    hits = json.loads(responses[3]["result"]["content"][0]["text"])
    assert len(hits) == 2

    unknown = handle_mcp_request({"jsonrpc": "2.0", "id": 9, "method": "unknown/method"}, store)
    assert unknown is not None and unknown["error"]["code"] == -32601
