"""Build a self-contained Anthropic MCPB (.mcpb) archive for vaultgraph-core."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import tomllib
import zipfile
from pathlib import Path


def _resolve_default_root() -> Path:
    candidate = Path(__file__).resolve().parents[2]
    if (candidate / "pyproject.toml").is_file():
        return candidate
    cwd = Path.cwd()
    if (cwd / "pyproject.toml").is_file():
        return cwd
    return candidate


ROOT = _resolve_default_root()


def _load_version(repo_root: Path) -> str:
    data = tomllib.loads((repo_root / "pyproject.toml").read_text(encoding="utf-8"))
    return str(data["project"]["version"])


def _normalized_zip_bytes(path: Path) -> bytes:
    raw = path.read_bytes()
    if path.suffix in {".py", ".json", ".md", ".txt", ".toml", ".yaml", ".yml"} or path.name == "LICENSE":
        return raw.replace(b"\r\n", b"\n")
    return raw


def build_mcpb(
    *,
    repo_root: Path = ROOT,
    output_dir: Path | None = None,
    server_json_path: Path | None = None,
    repo_slug: str = "qwnzkkldsfai/vaultgraph-core",
    oci_image_repo: str | None = None,
) -> dict[str, str]:
    version = _load_version(repo_root)
    out_dir = output_dir or (repo_root / "dist")
    out_dir.mkdir(parents=True, exist_ok=True)
    mcpb_name = f"vaultgraph-core-mcp-{version}.mcpb"
    mcpb_path = out_dir / mcpb_name

    manifest = {
        "manifest_version": "0.3",
        "name": "vaultgraph-core",
        "display_name": "VaultGraph Core",
        "version": version,
        "description": "AGPL-free GraphRAG license scanner, <60s eval harness & zero-dep stdio MCP server.",
        "author": {"name": "Operation Self-Sustain Engineering"},
        "license": "MIT",
        "repository": {"type": "git", "url": f"https://github.com/{repo_slug}"},
        "server": {
            "type": "python",
            "entry_point": "server/main.py",
            "mcp_config": {
                "command": "python3",
                "args": ["${__dirname}/server/main.py"],
                "env": {"PYTHONUNBUFFERED": "1"},
                "platform_overrides": {
                    "win32": {
                        "command": "python",
                        "args": ["${__dirname}/server/main.py"],
                        "env": {"PYTHONUNBUFFERED": "1"},
                    }
                },
            },
        },
        "tools": [
            {"name": "vg_query", "description": "Hybrid 1-hop Graph + RRF retriever over sample compliance corpus."},
            {"name": "vg_graph_neighbors", "description": "Inspect 1-hop knowledge-graph entity neighbors."},
            {"name": "vg_license_audit", "description": "Scan project dependencies/AST for AGPL/GPL/CC-BY-NC traps."},
        ],
        "compatibility": {
            "platforms": ["darwin", "win32", "linux"],
            "runtimes": {"python": ">=3.11 <4"},
        },
    }

    entry_main = (
        b"from __future__ import annotations\n"
        b"import sys\n"
        b"from pathlib import Path\n\n"
        b"SRC_DIR = Path(__file__).resolve().parent.parent / 'src'\n"
        b"if str(SRC_DIR) not in sys.path:\n"
        b"    sys.path.insert(0, str(SRC_DIR))\n\n"
        b"from vaultgraph_core.cli import main\n\n"
        b"if __name__ == '__main__':\n"
        b"    raise SystemExit(main(['mcp-stdio']))\n"
    )

    fixed_dt = (2026, 11, 30, 0, 0, 0)
    skip_names = {".DS_Store", "Thumbs.db"}
    skip_suffixes = {".pyc", ".pyo", ".pyd", ".tmp", ".orig"}
    with zipfile.ZipFile(mcpb_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        def _add_bytes(arcname: str, data: bytes) -> None:
            zi = zipfile.ZipInfo(arcname, date_time=fixed_dt)
            zi.create_system = 3
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o644 << 16
            zf.writestr(zi, data)

        _add_bytes("manifest.json", (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))
        _add_bytes("server/main.py", entry_main)
        for root_file in ("LICENSE", "README.md", "README.zh-CN.md", "pyproject.toml"):
            p = repo_root / root_file
            if p.is_file():
                _add_bytes(root_file, _normalized_zip_bytes(p))
        for folder in ("src", "config", "eval"):
            base = repo_root / folder
            for item in sorted(base.rglob("*")):
                if (
                    not item.is_file()
                    or "__pycache__" in item.parts
                    or item.name in skip_names
                    or item.suffix in skip_suffixes
                ):
                    continue
                rel = item.relative_to(repo_root).as_posix()
                _add_bytes(rel, _normalized_zip_bytes(item))

    digest = hashlib.sha256(mcpb_path.read_bytes()).hexdigest()
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise AssertionError(f"Unexpected SHA-256 digest: {digest}")

    download_url = f"https://github.com/{repo_slug}/releases/download/v{version}/{mcpb_name}"
    oci_base = (oci_image_repo or f"ghcr.io/{repo_slug.lower()}").rstrip("/")
    if server_json_path is not None:
        srv = json.loads(server_json_path.read_text(encoding="utf-8"))
        srv["version"] = version
        existing_oci = next(
            (p for p in srv.get("packages", []) if isinstance(p, dict) and p.get("registryType") == "oci"),
            None,
        )
        oci_entry = dict(existing_oci) if isinstance(existing_oci, dict) else {}
        oci_entry["registryType"] = "oci"
        oci_entry["identifier"] = f"{oci_base}:{version}"
        oci_entry.setdefault("transport", {"type": "stdio"})
        srv["packages"] = [
            {
                "registryType": "mcpb",
                "identifier": download_url,
                "version": version,
                "fileSha256": digest,
                "transport": {"type": "stdio"},
            },
            oci_entry,
        ]
        server_json_path.write_text(json.dumps(srv, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    return {
        "version": version,
        "mcpb_path": str(mcpb_path),
        "sha256": digest,
        "identifier": download_url,
        "oci_identifier": f"{oci_base}:{version}",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build vaultgraph-core MCPB bundle.")
    parser.add_argument("--repo-root", type=Path, default=_resolve_default_root())
    parser.add_argument("--output-dir", type=Path, default=None)
    parser.add_argument("--update-server-json", type=Path, default=None)
    parser.add_argument("--oci-image-repo", default=None)
    args = parser.parse_args(argv)
    res = build_mcpb(
        repo_root=args.repo_root,
        output_dir=args.output_dir,
        server_json_path=args.update_server_json,
        oci_image_repo=args.oci_image_repo,
    )
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
