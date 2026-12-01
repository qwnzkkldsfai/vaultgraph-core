"""Unit & integration tests for MIT Open-Core `vaultgraph-core`."""

from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from vaultgraph_core import __version__  # noqa: E402
from vaultgraph_core.cli import main  # noqa: E402
from vaultgraph_core.eval_harness import evaluate_sample_queries  # noqa: E402
from vaultgraph_core.license_guard import audit_directory  # noqa: E402
from vaultgraph_core.mcp_server import (  # noqa: E402
    MCP_TOOLS_SPEC,
    handle_mcp_request,
    run_mcp_stdio_server,
)
from vaultgraph_core.mcpb_builder import build_mcpb  # noqa: E402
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


def test_adversarial_regressions_license_mcp_pep517_and_equal_topk(tmp_path: Path, monkeypatch) -> None:
    # 1. Equal-top_k evaluation never downgrades baseline below hybrid top_k
    ev_k2 = evaluate_sample_queries(top_k=2)
    assert ev_k2["top_k"] == 2
    assert ev_k2["summary"]["hybrid_coverage_at_k"] > ev_k2["summary"]["baseline_coverage_at_k"]
    assert ev_k2["summary"]["coverage_delta_pp"] > 0.0

    # 2. Parent directory named 'venv' does NOT skip auditing nested project files
    nested_root = tmp_path / "venv" / "my_dirty_project"
    nested_root.mkdir(parents=True)
    (nested_root / "leak.py").write_text("import fitz\n", encoding="utf-8")
    (nested_root / ".venv").mkdir()
    (nested_root / ".venv" / "ignored.py").write_text("import fitz\n", encoding="utf-8")
    nested_rep = audit_directory(nested_root, check_installed=False)
    assert nested_rep.scanned_files == 1
    assert nested_rep.passed is False
    assert [v.package for v in nested_rep.violations] == ["fitz"]

    # 3. License-Expression, Classifier, and full GPL string formats caught cleanly
    from vaultgraph_core import license_guard

    class _FakeMeta(dict):
        def get_all(self, key: str, failobj=None):
            return self.get(f"__all_{key}", failobj)

    class _FakeDist:
        def __init__(self, name: str, meta_dict: dict):
            self.metadata = _FakeMeta(meta_dict)
            self.metadata["Name"] = name

    fake_dists = [
        _FakeDist("clean-mit", {"License": "MIT"}),
        _FakeDist("clean-lgpl", {"License": "GNU Lesser General Public License v2.1"}),
        _FakeDist("bad-expr", {"License-Expression": "MIT OR AGPL-3.0-only"}),
        _FakeDist(
            "bad-clf",
            {"__all_Classifier": ["License :: OSI Approved :: GNU General Public License v3 (GPLv3)"]},
        ),
    ]
    monkeypatch.setattr(license_guard.importlib_metadata, "distributions", lambda: fake_dists)
    env_hits = {v.package for v in license_guard.audit_installed_packages()}
    assert env_hits == {"bad-expr", "bad-clf"}

    # 4. Malformed MCP JSON-RPC & Content-Length framing hardening
    store = SampleGraphStore()
    assert handle_mcp_request([], store)["error"]["code"] == -32600
    bad_k = handle_mcp_request(
        {
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {"name": "vg_query", "arguments": {"query": "CWE-89", "top_k": -1}},
        },
        store,
    )
    assert bad_k is not None and bad_k["error"]["code"] == -32602

    lsp_req = json.dumps({"jsonrpc": "2.0", "id": 11, "method": "tools/list"})
    lsp_frame = f"Content-Type: application/vscode-jsonrpc; charset=utf-8\r\nContent-Length: {len(lsp_req)}\r\n\r\n{lsp_req}"
    lsp_out = io.StringIO()
    assert run_mcp_stdio_server(store, stdin=io.StringIO(lsp_frame), stdout=lsp_out) == 0
    assert "Content-Length:" in lsp_out.getvalue() and "vg_license_audit" in lsp_out.getvalue()

    # 5. PEP 517 build_sdist + Provides-Extra wheel metadata completeness
    monkeypatch.syspath_prepend(str(ROOT))
    import _pep517

    monkeypatch.chdir(ROOT)
    sdist_name = _pep517.build_sdist(str(tmp_path / "dist"))
    assert sdist_name.endswith(".tar.gz") and (tmp_path / "dist" / sdist_name).is_file()
    whl_name = _pep517.build_wheel(str(tmp_path / "dist"))

    with zipfile.ZipFile(tmp_path / "dist" / whl_name) as zf:
        meta_txt = zf.read(f"vaultgraph_core-{__version__}.dist-info/METADATA").decode("utf-8")
        assert "Provides-Extra: local" in meta_txt
        assert 'extra == "local"' in meta_txt


def test_mcp_registry_and_discovery_manifests(tmp_path: Path, monkeypatch: Any) -> None:
    glama = json.loads((ROOT / "glama.json").read_text(encoding="utf-8"))
    assert "qwnzkkldsfai" in glama["maintainers"]

    server = json.loads((ROOT / "server.json").read_text(encoding="utf-8"))
    assert server["name"] == "io.github.qwnzkkldsfai/vaultgraph-core"
    assert 1 <= len(server["description"]) <= 100
    assert server["version"] == __version__
    assert server["repository"]["source"] == "github"
    mcpb_pkg = next(p for p in server["packages"] if p.get("registryType") == "mcpb")
    oci_pkg = next(p for p in server["packages"] if p.get("registryType") == "oci")
    assert mcpb_pkg["version"] == __version__
    assert "mcp" in mcpb_pkg["identifier"].lower()
    assert oci_pkg["identifier"] == f"ghcr.io/qwnzkkldsfai/vaultgraph-core:{__version__}"
    assert oci_pkg["transport"]["type"] == "stdio"

    pyproject_txt = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'vaultgraph = "vaultgraph_core.cli:main"' in pyproject_txt
    assert 'vaultgraph-core = "vaultgraph_core.cli:main"' in pyproject_txt

    for tool in MCP_TOOLS_SPEC:
        ann = tool.get("annotations", {})
        assert ann.get("readOnlyHint") is True
        assert ann.get("destructiveHint") is False
        assert ann.get("idempotentHint") is True
        assert ann.get("openWorldHint") is False
        schema = tool["inputSchema"]
        assert schema.get("additionalProperties") is False
        for prop_schema in schema.get("properties", {}).values():
            assert str(prop_schema.get("description") or "").strip()

    # Enforce required fields, additionalProperties=False, and is_dir() at runtime
    store = SampleGraphStore()
    bad_extra = handle_mcp_request(
        {
            "jsonrpc": "2.0",
            "id": 91,
            "method": "tools/call",
            "params": {"name": "vg_query", "arguments": {"query": "CWE-89", "unknown_arg": 1}},
        },
        store,
    )
    assert bad_extra is not None and bad_extra["error"]["code"] == -32602
    missing_req = handle_mcp_request(
        {
            "jsonrpc": "2.0",
            "id": 92,
            "method": "tools/call",
            "params": {"name": "vg_graph_neighbors", "arguments": {}},
        },
        store,
    )
    assert missing_req is not None and missing_req["error"]["code"] == -32602
    file_target = handle_mcp_request(
        {
            "jsonrpc": "2.0",
            "id": 93,
            "method": "tools/call",
            "params": {"name": "vg_license_audit", "arguments": {"target": str(ROOT / "README.md")}},
        },
        store,
    )
    assert file_target is not None and file_target["error"]["code"] == -32602

    smithery_txt = (ROOT / "smithery.yaml").read_text(encoding="utf-8")
    assert "type: stdio" in smithery_txt and "mcp-stdio" in smithery_txt
    dockerfile_txt = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert 'ENTRYPOINT ["vaultgraph", "mcp-stdio"]' in dockerfile_txt
    assert 'LABEL io.modelcontextprotocol.server.name="io.github.qwnzkkldsfai/vaultgraph-core"' in dockerfile_txt
    for required_copy in ("pyproject.toml", "_pep517.py", "LICENSE", "README.md", "README.zh-CN.md", "config", "eval", "src"):
        assert (ROOT / required_copy).exists(), f"Missing Dockerfile COPY target: {required_copy}"

    readme_txt = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "https://glama.ai/mcp/servers/@qwnzkkldsfai/vaultgraph-core" in readme_txt
    assert "uvx --from" in readme_txt

    built = build_mcpb(repo_root=ROOT, output_dir=tmp_path / "mcpb_out")
    mcpb_file = Path(built["mcpb_path"])
    assert mcpb_file.is_file()
    assert built["sha256"] == server["packages"][0]["fileSha256"]
    assert built["identifier"] == server["packages"][0]["identifier"]
    unpack_dir = tmp_path / "mcpb_unpacked"
    with zipfile.ZipFile(mcpb_file) as zf:
        names = zf.namelist()
        assert not any("__pycache__" in n or n.endswith((".pyc", ".pyo", ".DS_Store")) for n in names)
        m = json.loads(zf.read("manifest.json").decode("utf-8"))
        assert m["version"] == __version__
        assert m["server"]["mcp_config"]["platform_overrides"]["win32"]["command"] == "python"
        assert "server/main.py" in names
        zf.extractall(unpack_dir)

    proc_in = "\n".join(
        [
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "vg_query", "arguments": {"query": "CWE-89 — emdash", "top_k": 1}}}),
        ]
    ) + "\n"
    proc_env = os.environ.copy()
    proc_env.pop("PYTHONUTF8", None)
    proc_env.pop("PYTHONIOENCODING", None)
    proc = subprocess.run(
        [sys.executable, str(unpack_dir / "server" / "main.py")],
        input=proc_in.encode("utf-8"),
        env=proc_env,
        capture_output=True,
        timeout=15,
        check=True,
    )
    lines = [json.loads(line) for line in proc.stdout.decode("utf-8").strip().splitlines()]
    assert len(lines) == 2 and lines[0]["result"]["serverInfo"]["version"] == __version__
    assert json.loads(lines[1]["result"]["content"][0]["text"])[0]["section_id"]

    # Exercise server_json_path update preserving extra OCI package fields + non-editable wheel CWD fallback
    staged_repo = tmp_path / "staged_repo"
    for folder in ("src", "config", "eval"):
        shutil.copytree(ROOT / folder, staged_repo / folder)
    for root_file in ("LICENSE", "README.md", "README.zh-CN.md", "pyproject.toml", "_pep517.py"):
        shutil.copy2(ROOT / root_file, staged_repo / root_file)
    staged_server = staged_repo / "server.json"
    srv_seed = json.loads((ROOT / "server.json").read_text(encoding="utf-8"))
    for pkg in srv_seed["packages"]:
        if pkg.get("registryType") == "oci":
            pkg["runtimeHint"] = "docker"
            pkg["runtimeArguments"] = [{"type": "named", "name": "--rm"}]
    staged_server.write_text(json.dumps(srv_seed, indent=2) + "\n", encoding="utf-8")

    monkeypatch.syspath_prepend(str(ROOT))
    import _pep517

    monkeypatch.chdir(ROOT)
    wheel_dir = tmp_path / "wheel_build"
    wheel_dir.mkdir(parents=True, exist_ok=True)
    built_whl = _pep517.build_wheel(str(wheel_dir))

    env_wheel = os.environ.copy()
    env_wheel["PYTHONPATH"] = str(wheel_dir / built_whl)
    mod_proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "vaultgraph_core.mcpb_builder",
            "--output-dir",
            str(tmp_path / "wheel_mcpb"),
            "--update-server-json",
            str(staged_server),
        ],
        cwd=str(staged_repo),
        env=env_wheel,
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
    )
    mod_out = json.loads(mod_proc.stdout)
    assert mod_out["oci_identifier"] == f"ghcr.io/qwnzkkldsfai/vaultgraph-core:{__version__}"
    updated_srv = json.loads(staged_server.read_text(encoding="utf-8"))
    oci_after = next(p for p in updated_srv["packages"] if p.get("registryType") == "oci")
    assert oci_after["runtimeHint"] == "docker"
    assert oci_after["runtimeArguments"] == [{"type": "named", "name": "--rm"}]


def test_pep517_metadata_includes_rich_fields_and_readme(tmp_path: Path, monkeypatch) -> None:
    import importlib.util
    import tarfile
    import tomllib
    import zipfile
    from email.parser import BytesParser

    root = Path(__file__).resolve().parents[1]
    monkeypatch.chdir(root)
    pyproject = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    version = str(pyproject["project"]["version"])
    spec = importlib.util.spec_from_file_location("_pep517_vaultgraph_test", root / "_pep517.py")
    assert spec is not None and spec.loader is not None
    backend = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(backend)

    wheel_dir = tmp_path / "wheel"
    sdist_dir = tmp_path / "sdist"
    wheel_name = backend.build_wheel(str(wheel_dir))
    sdist_name = backend.build_sdist(str(sdist_dir))

    with zipfile.ZipFile(wheel_dir / wheel_name, "r") as zf:
        names = zf.namelist()
        assert not any(".worktrees" in n for n in names)
        meta_raw = zf.read(f"vaultgraph_core-{version}.dist-info/METADATA")

    with tarfile.open(sdist_dir / sdist_name, "r:gz") as tf:
        tar_names = tf.getnames()
        assert not any(
            seg in n.split("/")
            for n in tar_names
            for seg in (".worktrees", ".git", "__pycache__", ".pytest_cache")
        )
        pkg_member = tf.extractfile(f"vaultgraph_core-{version}/PKG-INFO")
        assert pkg_member is not None
        pkg_info_raw = pkg_member.read()

    for raw in (meta_raw, pkg_info_raw):
        msg = BytesParser().parsebytes(raw)
        assert msg["Metadata-Version"] == "2.1"
        assert msg["Name"] == "vaultgraph-core"
        assert msg["Version"] == version
        assert pyproject["project"]["authors"][0]["name"] in (msg["Author-email"] or "")
        assert "graphrag" in (msg["Keywords"] or "").lower()
        assert len(msg.get_all("Classifier", [])) >= 4
        assert msg["Description-Content-Type"] == "text/markdown; charset=UTF-8"
        body = msg.get_payload()
        assert isinstance(body, str)
        assert "\r" not in body
        assert "# VaultGraph Core" in body
        assert "https://ko-fi.com/operation_self_sustain/shop" in body
        assert "https://citizenjie.gumroad.com/l/vaultgraph-mcpguard-free-eval-pack" in body
        assert "https://ko-fi.com/operation_self_sustain/commissions" in body
        assert "https://qwnzkkldsfai.github.io/operation-self-sustain/demos/" in body





