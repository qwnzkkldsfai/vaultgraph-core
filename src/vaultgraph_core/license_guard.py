"""Deterministic Commercial-Clean License Quarantine Scanner.

Detects AGPL-3.0, GPL, SSPL, and CC-BY-NC-SA-4.0 contamination across
Python AST imports, dependency manifests, and optional active environment packages.
"""

from __future__ import annotations

import ast
import importlib.metadata as importlib_metadata
import json
import re
import tomllib
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

_DEP_NAME_RE = re.compile(r"^\s*([A-Za-z0-9_.\-]+)")


@dataclass
class LicenseViolation:
    source: str
    package: str
    reason: str
    kind: str


@dataclass
class LicenseAuditReport:
    passed: bool
    scanned_files: int
    violations: list[LicenseViolation] = field(default_factory=list)
    approved_stack: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "scanned_files": self.scanned_files,
            "violation_count": len(self.violations),
            "violations": [asdict(v) for v in self.violations],
            "approved_stack": self.approved_stack,
        }


def resolve_data_file(*rel_parts: str) -> Path:
    repo_candidate = Path(__file__).resolve().parents[2].joinpath(*rel_parts)
    if repo_candidate.is_file():
        return repo_candidate
    pkg_candidate = Path(__file__).resolve().parent / "data" / Path(*rel_parts)
    if pkg_candidate.is_file():
        return pkg_candidate
    raise FileNotFoundError(f"Bundled data file not found: {'/'.join(rel_parts)}")


def load_license_quarantine() -> dict[str, Any]:
    path = resolve_data_file("config", "license_quarantine.json")
    return json.loads(path.read_text(encoding="utf-8"))


def _normalize_pkg(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip().lower())


def _build_forbidden_lookup() -> tuple[dict[str, str], tuple[str, ...], dict[str, str]]:
    cfg = load_license_quarantine()
    raw_forbidden = cfg.get("forbidden_packages", {})
    lookup: dict[str, str] = {}
    for pkg, reason in raw_forbidden.items():
        lookup[pkg.lower()] = str(reason)
        lookup[_normalize_pkg(pkg)] = str(reason)
    prefixes = tuple(str(p).upper() for p in cfg.get("forbidden_license_prefixes", []))
    approved = {str(k): str(v) for k, v in cfg.get("approved_stack", {}).items()}
    return lookup, prefixes, approved


def scan_python_ast_imports(py_path: Path, forbidden: dict[str, str]) -> list[LicenseViolation]:
    violations: list[LicenseViolation] = []
    source = py_path.read_text(encoding="utf-8", errors="replace")
    try:
        tree = ast.parse(source, filename=str(py_path))
    except SyntaxError:
        return violations

    for node in ast.walk(tree):
        modules: list[str] = []
        if isinstance(node, ast.Import):
            modules = [alias.name.split(".")[0] for alias in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module:
            modules = [node.module.split(".")[0]]
        for mod in modules:
            low = mod.lower()
            norm = _normalize_pkg(mod)
            reason = forbidden.get(low) or forbidden.get(norm)
            if reason:
                violations.append(
                    LicenseViolation(
                        source=f"{py_path.name}:{node.lineno}",
                        package=mod,
                        reason=reason,
                        kind="python_import",
                    )
                )
    return violations


def scan_dependency_specs(
    deps: list[str],
    *,
    source_name: str,
    forbidden: dict[str, str],
) -> list[LicenseViolation]:
    violations: list[LicenseViolation] = []
    for raw in deps:
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        m = _DEP_NAME_RE.match(line)
        if not m:
            continue
        pkg = m.group(1)
        norm = _normalize_pkg(pkg)
        reason = forbidden.get(pkg.lower()) or forbidden.get(norm)
        if reason:
            violations.append(
                LicenseViolation(
                    source=source_name,
                    package=pkg,
                    reason=reason,
                    kind="dependency_spec",
                )
            )
    return violations


def audit_directory(
    root: Path,
    *,
    check_installed: bool = False,
) -> LicenseAuditReport:
    forbidden, prefixes, approved = _build_forbidden_lookup()
    violations: list[LicenseViolation] = []
    scanned = 0

    skip_dirs = {"__pycache__", ".git", ".venv", "venv", ".pytest_cache", ".ruff_cache", "build", "dist"}
    for path in sorted(root.rglob("*")):
        if not path.is_file() or any(part in skip_dirs for part in path.parts):
            continue
        rel = path.relative_to(root).as_posix()
        if path.suffix == ".py":
            scanned += 1
            violations.extend(scan_python_ast_imports(path, forbidden))
        elif path.name.startswith("requirements") and path.suffix == ".txt":
            scanned += 1
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            violations.extend(scan_dependency_specs(lines, source_name=rel, forbidden=forbidden))
        elif path.name == "pyproject.toml":
            scanned += 1
            data = tomllib.loads(path.read_text(encoding="utf-8"))
            proj = data.get("project", {})
            all_deps = list(proj.get("dependencies", []))
            for extra_deps in proj.get("optional-dependencies", {}).values():
                all_deps.extend(extra_deps)
            violations.extend(scan_dependency_specs(all_deps, source_name=rel, forbidden=forbidden))

    if check_installed:
        for dist in importlib_metadata.distributions():
            name = str(dist.metadata.get("Name") or "")
            lic = str(dist.metadata.get("License") or "").strip()
            norm = _normalize_pkg(name)
            if norm in forbidden:
                violations.append(
                    LicenseViolation(
                        source="installed_env",
                        package=name,
                        reason=forbidden[norm],
                        kind="installed_package",
                    )
                )
            elif lic:
                upper_lic = lic.upper()
                for pref in prefixes:
                    if upper_lic.startswith(pref):
                        violations.append(
                            LicenseViolation(
                                source="installed_env",
                                package=name,
                                reason=f"Quarantined license metadata: {lic}",
                                kind="installed_license",
                            )
                        )
                        break

    return LicenseAuditReport(
        passed=len(violations) == 0,
        scanned_files=scanned,
        violations=violations,
        approved_stack=approved,
    )
