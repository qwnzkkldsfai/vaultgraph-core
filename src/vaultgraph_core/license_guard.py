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


_QUARANTINE_LICENSE_RE = re.compile(
    r"(?:GNU\s+(?:GENERAL\s+PUBLIC|AFFERO)|(?<![A-Z])(?:AGPL|GPL|SSPL|CPML|CC-BY-NC)(?:[-_\s]?\d|\b))",
    re.IGNORECASE,
)


def audit_installed_packages(
    forbidden: dict[str, str] | None = None,
    prefixes: tuple[str, ...] | None = None,
) -> list[LicenseViolation]:
    if forbidden is None or prefixes is None:
        forbidden_map, pref_tuple, _ = _build_forbidden_lookup()
    else:
        forbidden_map, pref_tuple = forbidden, prefixes
    violations: list[LicenseViolation] = []
    for dist in importlib_metadata.distributions():
        name = str(dist.metadata.get("Name") or "")
        norm = _normalize_pkg(name)
        if norm in forbidden_map:
            violations.append(
                LicenseViolation(
                    source="installed_env",
                    package=name,
                    reason=forbidden_map[norm],
                    kind="installed_package",
                )
            )
            continue

        lic_candidates: list[str] = []
        for field_name in ("License", "License-Expression"):
            val = str(dist.metadata.get(field_name) or "").strip()
            if val:
                lic_candidates.append(val)
        get_all = getattr(dist.metadata, "get_all", None)
        if callable(get_all):
            for clf in get_all("Classifier") or []:
                clf_str = str(clf).strip()
                if "License ::" in clf_str:
                    lic_candidates.append(clf_str)

        matched_lic: str | None = None
        for cand in lic_candidates:
            upper = cand.upper()
            if _QUARANTINE_LICENSE_RE.search(cand) or any(upper.startswith(p) for p in pref_tuple):
                matched_lic = cand
                break
        if matched_lic:
            violations.append(
                LicenseViolation(
                    source="installed_env",
                    package=name,
                    reason=f"Quarantined license metadata: {matched_lic}",
                    kind="installed_license",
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

    skip_dirs_lower = {
        "__pycache__",
        ".git",
        ".venv",
        ".worktrees",
        "venv",
        ".pytest_cache",
        ".ruff_cache",
        "build",
        "dist",
    }
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel_obj = path.relative_to(root)
        if any(part.lower() in skip_dirs_lower for part in rel_obj.parts[:-1]):
            continue
        rel = rel_obj.as_posix()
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
        violations.extend(audit_installed_packages(forbidden=forbidden, prefixes=prefixes))

    return LicenseAuditReport(
        passed=len(violations) == 0,
        scanned_files=scanned,
        violations=violations,
        approved_stack=approved,
    )
