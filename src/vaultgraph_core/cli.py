"""Zero-Dependency CLI for VaultGraph Core (MIT Open-Core Edition)."""

from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from pathlib import Path
from typing import Any

from vaultgraph_core import __version__
from vaultgraph_core.eval_harness import evaluate_sample_queries
from vaultgraph_core.license_guard import audit_directory, audit_installed_packages
from vaultgraph_core.mcp_server import MCP_PROTOCOL_VERSION, MCP_TOOLS_SPEC, run_mcp_stdio_server
from vaultgraph_core.sample_store import SampleGraphStore


def _cmd_self_check(_args: argparse.Namespace) -> int:
    pkg_root = Path(__file__).resolve().parents[2]
    if not (pkg_root / "pyproject.toml").is_file():
        pkg_root = Path(__file__).resolve().parent
    lic = audit_directory(pkg_root, check_installed=False)
    if not lic.passed:
        print(f"[VAULTGRAPH_CORE_SELF_CHECK_FAIL] violations={lic.violations}")
        return 1
    ev = evaluate_sample_queries()
    print(
        f"[VAULTGRAPH_CORE_SELF_CHECK] OK | version={__version__} | "
        f"mcp={MCP_PROTOCOL_VERSION}({len(MCP_TOOLS_SPEC)} tools) | "
        f"sample_gain=+{ev['summary']['coverage_delta_pp']}pp | "
        f"license=CLEAN({lic.scanned_files} files)"
    )
    return 0


def _cmd_doctor(args: argparse.Namespace) -> int:
    ollama_url = args.ollama_url.rstrip("/")
    ollama_online = False
    models: list[str] = []
    try:
        with urllib.request.urlopen(f"{ollama_url}/api/tags", timeout=2.0) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            ollama_online = True
            models = [str(m.get("name")) for m in data.get("models", [])]
    except Exception:
        pass

    optional_deps: dict[str, bool] = {}
    for mod in ("qdrant_client", "ollama", "pypdf", "pdfplumber"):
        try:
            __import__(mod)
            optional_deps[mod] = True
        except ImportError:
            optional_deps[mod] = False

    pkg_root = Path(__file__).resolve().parents[2]
    if not (pkg_root / "pyproject.toml").is_file():
        pkg_root = Path(__file__).resolve().parent
    project_lic = audit_directory(pkg_root, check_installed=False)
    env_warnings = [v.package for v in audit_installed_packages()]

    passed = project_lic.passed and (not args.strict_env or len(env_warnings) == 0)
    payload: dict[str, Any] = {
        "package": "vaultgraph-core",
        "version": __version__,
        "python": sys.version.split()[0],
        "ollama_online": ollama_online,
        "ollama_models": models,
        "optional_permissive_packages": optional_deps,
        "project_license_clean": project_lic.passed,
        "license_audit_passed": passed,
        "license_violations": [v.package for v in project_lic.violations],
        "active_env_warnings": env_warnings,
    }
    print(json.dumps(payload, indent=2, ensure_ascii=False))
    return 0 if passed else 1


def _cmd_license_audit(args: argparse.Namespace) -> int:
    target = args.target or Path.cwd()
    report = audit_directory(target, check_installed=args.check_installed)
    print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
    return 0 if report.passed else 1


def _cmd_eval(args: argparse.Namespace) -> int:
    if args.corpus != "sample":
        print(
            json.dumps(
                {
                    "error": f"Corpus '{args.corpus}' is outside Open-Core 'sample' scope.",
                    "upgrade_hint": "Full 7-framework AppSec/AI Compliance ingestion & pre-baked snapshots ship in VaultGraph Clean-Room Appliance ($79) / Pro ($149): https://qwnzkkldsfai.github.io/operation-self-sustain/",
                },
                indent=2,
            )
        )
        return 2
    report = evaluate_sample_queries(top_k=args.top_k)
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


def _cmd_mcp_stdio(_args: argparse.Namespace) -> int:
    store = SampleGraphStore()
    return run_mcp_stdio_server(store)


def build_parser() -> argparse.ArgumentParser:
    invoked = Path(sys.argv[0]).stem.lower() if sys.argv else "vaultgraph"
    prog_name = "vaultgraph-core" if invoked == "vaultgraph-core" else "vaultgraph"
    parser = argparse.ArgumentParser(
        prog=prog_name,
        description="VaultGraph Core (MIT) — Clean-Room License Audit, Sample Graph+RRF Eval & Stdio MCP.",
    )
    parser.add_argument("--self-check", action="store_true", help="Run zero-dep self-check and exit.")
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("self-check", help="Run zero-dep self-check and exit.")

    p_doc = sub.add_parser("doctor", help="Check Python, Ollama, embedded Qdrant, and license hygiene.")
    p_doc.add_argument("--ollama-url", default="http://127.0.0.1:11434")
    p_doc.add_argument(
        "--strict-env",
        action="store_true",
        help="Fail if unrelated installed packages in active Python environment trigger quarantine.",
    )

    p_lic = sub.add_parser("license-audit", help="Scan project/environment for copyleft/NC contamination.")
    p_lic.add_argument("--target", type=Path, default=None)
    p_lic.add_argument("--check-installed", action="store_true")

    p_eval = sub.add_parser("eval", help="Run Golden Retrieval Eval comparing Hybrid Graph+RRF vs Baseline.")
    p_eval.add_argument("--golden", action="store_true", help="Run golden sample query benchmark.")
    p_eval.add_argument("--corpus", default="sample", help="Target corpus ('sample' in MIT Open-Core).")
    p_eval.add_argument("--top-k", type=int, default=2)

    sub.add_parser("mcp-stdio", help="Start zero-dep stdio JSON-RPC 2.0 MCP server (2024-11-05).")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.self_check or args.command == "self-check":
        return _cmd_self_check(args)
    if args.command == "doctor":
        return _cmd_doctor(args)
    if args.command == "license-audit":
        return _cmd_license_audit(args)
    if args.command == "eval":
        return _cmd_eval(args)
    if args.command == "mcp-stdio":
        return _cmd_mcp_stdio(args)
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
