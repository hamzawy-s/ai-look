"""Canonical SCA adapter for Adapter 1 (PyPI, npm, Packagist/PHP).

Python 3.10.11 compatible (uses ``tomllib`` on 3.11+, ``tomli`` if installed,
or a bounded stdlib array parser for ``pyproject.toml``).

Reuses existing ``ai_intelligence/knowledge.py::KnowledgeService.lookup_osv()``
(cache-first, offline by default) rather than creating a second vulnerability DB.
Also supports ``LocalAdvisoryProvider`` for deterministic offline JSON DBs.

All matched dependency advisories are emitted with ``status=FindingStatus.OPEN``
and ``requires_human_review=True`` to keep advisories distinct from confirmed
application vulnerabilities.
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Protocol

from core_engine import Finding, FindingStatus, Severity
from adapters.adapter1.sast import IGNORED_DIRS

try:  # Python 3.11+
    import tomllib as _toml_loader  # type: ignore[import-not-found]
except ModuleNotFoundError:  # Python 3.10.11 fallback
    try:
        import tomli as _toml_loader  # type: ignore[import-not-found]
    except ModuleNotFoundError:
        _toml_loader = None

SUPPORTED_MANIFESTS = frozenset({
    "requirements.txt", "requirements-dev.txt", "pyproject.toml",
    "package.json", "package-lock.json",
    "composer.json", "composer.lock",
})

UNSUPPORTED_ECOSYSTEMS = (
    "Go (go.mod/go.sum)",
    "Rust (Cargo.toml/Cargo.lock)",
    "Java/JVM (pom.xml/build.gradle)",
    "Ruby (Gemfile/Gemfile.lock)",
    ".NET (packages.config/*.csproj)",
)

_OSV_ECOSYSTEM_MAP = {
    "pypi": "PyPI",
    "npm": "npm",
    "packagist": "Packagist",
}


@dataclass(frozen=True)
class Dependency:
    ecosystem: str
    name: str
    specifier: str
    manifest: str
    exact_version: Optional[str] = None
    direct: bool = True
    lockfile: bool = False


@dataclass(frozen=True)
class Advisory:
    ecosystem: str
    package: str
    affected: str
    fixed_version: Optional[str] = None
    advisory_id: str = ""
    cve_id: Optional[str] = None
    cwe_id: Optional[str] = None
    severity: str = "HIGH"
    cvss_score: Optional[float] = None
    source: str = "local-advisory-db"
    summary: str = ""


class VulnerabilityProvider(Protocol):
    name: str

    def advisories_for(self, dependency: Dependency) -> Iterable[Advisory]:
        ...


class LocalAdvisoryProvider:
    """Offline JSON advisory DB provider."""

    name = "local-json"

    def __init__(self, advisories: Iterable[Advisory] = ()) -> None:
        self._advisories = list(advisories)

    @classmethod
    def from_path(cls, path: str | Path | None) -> "LocalAdvisoryProvider":
        if path is None:
            return cls()
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        rows = data.get("advisories", []) if isinstance(data, dict) else data
        if not isinstance(rows, list):
            raise ValueError("Advisory DB must be a list or {'advisories': [...]}")
        advisories: List[Advisory] = []
        for row in rows:
            if not isinstance(row, dict):
                raise ValueError("Each advisory must be an object")
            advisories.append(
                Advisory(
                    ecosystem=str(row["ecosystem"]).lower(),
                    package=_normalize_name(str(row["package"])),
                    affected=str(row.get("affected", "*")),
                    fixed_version=row.get("fixed_version") or row.get("fixed"),
                    advisory_id=str(row.get("advisory_id") or row.get("id") or row.get("cve_id") or row.get("cve") or ""),
                    cve_id=row.get("cve_id") or row.get("cve"),
                    cwe_id=row.get("cwe_id") or row.get("cwe"),
                    severity=str(row.get("severity", "HIGH")).upper(),
                    cvss_score=row.get("cvss_score"),
                    source=str(row.get("source", "local-advisory-db")),
                    summary=str(row.get("summary", "")),
                )
            )
        return cls(advisories)

    @property
    def count(self) -> int:
        return len(self._advisories)

    def advisories_for(self, dependency: Dependency) -> Iterable[Advisory]:
        norm = _normalize_name(dependency.name)
        return [
            a for a in self._advisories
            if a.ecosystem == dependency.ecosystem and _normalize_name(a.package) == norm
        ]


class KnowledgeOSVProvider:
    """Delegates SCA advisory lookups directly to existing ``KnowledgeService.lookup_osv``."""

    name = "knowledge-osv"

    def __init__(self, knowledge_service: Any) -> None:
        self._ks = knowledge_service

    @property
    def count(self) -> int:
        return 0

    def advisories_for(self, dependency: Dependency) -> Iterable[Advisory]:
        osv_eco = _OSV_ECOSYSTEM_MAP.get(dependency.ecosystem)
        if not osv_eco:
            return []
        res = self._ks.lookup_osv(
            package=dependency.name,
            ecosystem=osv_eco,
            version=dependency.exact_version,
        )
        if not res or not res.get("available"):
            return []
        vulns = (res.get("facts") or {}).get("vulnerabilities") or []
        out: List[Advisory] = []
        for v in vulns:
            aliases = v.get("aliases") or []
            cve = next((a for a in aliases if str(a).upper().startswith("CVE-")), None)
            out.append(
                Advisory(
                    ecosystem=dependency.ecosystem,
                    package=dependency.name,
                    affected=f"=={dependency.exact_version}" if dependency.exact_version else "*",
                    fixed_version=None,
                    advisory_id=str(v.get("id") or cve or "OSV"),
                    cve_id=cve,
                    cwe_id=None,
                    severity="HIGH",
                    cvss_score=None,
                    source="osv",
                    summary=str(v.get("summary") or "OSV advisory matched package."),
                )
            )
        return out


@dataclass
class SCAResult:
    findings: List[Finding] = field(default_factory=list)
    dependencies: List[Dependency] = field(default_factory=list)
    manifests_scanned: int = 0
    manifests_skipped: int = 0
    skipped: List[Dict[str, str]] = field(default_factory=list)
    truncated: bool = False
    provider: str = "local-json"
    network_used: bool = False

    def summary(self) -> Dict[str, Any]:
        return {
            "manifests_scanned": self.manifests_scanned,
            "manifests_skipped": self.manifests_skipped,
            "dependencies": len(self.dependencies),
            "provider": self.provider,
            "network_used": self.network_used,
            "truncated": self.truncated,
            "finding_count": len(self.findings),
            "authoritative_confirmation": False,
            "unsupported_ecosystems": list(UNSUPPORTED_ECOSYSTEMS),
            "skipped": self.skipped[:50],
        }


def _normalize_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", (name or "").strip().lower())


def _version_key(version: str) -> tuple:
    version = version.strip().lstrip("v=").split("+", 1)[0]
    main, _, pre = version.partition("-")
    parts: List[int] = []
    for piece in main.split("."):
        m = re.match(r"(\d+)", piece)
        parts.append(int(m.group(1)) if m else 0)
    while len(parts) < 4:
        parts.append(0)
    return (*parts, 0 if pre else 1, pre)


def _compare(a: str, b: str) -> int:
    ka, kb = _version_key(a), _version_key(b)
    return (ka > kb) - (ka < kb)


def _clauses(specifier: str) -> List[tuple[str, str]]:
    spec = (specifier or "").strip()
    if spec in {"", "*", "latest"}:
        return []
    if spec.startswith("^"):
        base = spec[1:].strip()
        nums = [int(x) if x.isdigit() else 0 for x in base.split(".")[:3]]
        while len(nums) < 3:
            nums.append(0)
        if nums[0] > 0:
            upper = f"{nums[0] + 1}.0.0"
        elif nums[1] > 0:
            upper = f"0.{nums[1] + 1}.0"
        else:
            upper = f"0.0.{nums[2] + 1}"
        return [(">=", base), ("<", upper)]
    if spec.startswith("~"):
        base = spec[1:].strip()
        nums = [int(x) if x.isdigit() else 0 for x in base.split(".")[:3]]
        while len(nums) < 3:
            nums.append(0)
        return [(">=", base), ("<", f"{nums[0]}.{nums[1] + 1}.0")]
    out: List[tuple[str, str]] = []
    for raw in re.split(r"[, ]+", spec):
        raw = raw.strip()
        if not raw or raw == "*":
            continue
        m = re.match(r"^(===|==|!=|>=|<=|~=|>|<)?\s*([^\s,;]+)$", raw)
        if not m:
            continue
        op, version = m.groups()
        op = op or "=="
        if version.endswith(".*"):
            base = version[:-2]
            nums = [int(x) if x.isdigit() else 0 for x in base.split(".")]
            nums[-1] += 1
            out.extend([(">=", base), ("<", ".".join(map(str, nums)))])
        elif op == "~=":
            nums = [int(x) if x.isdigit() else 0 for x in version.split(".")]
            upper = nums[:-1] or [nums[0]]
            upper[-1] += 1
            out.extend([(">=", version), ("<", ".".join(map(str, upper)))])
        else:
            out.append((op, version))
    return out


def version_satisfies(version: str, specifier: str) -> bool:
    for op, wanted in _clauses(specifier):
        cmp = _compare(version, wanted)
        ok = {
            "==": cmp == 0, "===": cmp == 0, "!=": cmp != 0,
            ">": cmp > 0, ">=": cmp >= 0, "<": cmp < 0, "<=": cmp <= 0,
        }[op]
        if not ok:
            return False
    return True


def specifiers_overlap(left: str, right: str) -> bool:
    candidates = {"0.0.0", "9999.0.0"}
    for spec in (left, right):
        for _op, version in _clauses(spec):
            candidates.add(version)
            nums = [int(x) if x.isdigit() else 0 for x in version.split("-")[0].split(".")]
            while len(nums) < 3:
                nums.append(0)
            candidates.add(f"{nums[0]}.{nums[1]}.{nums[2] + 1}")
            candidates.add(f"{nums[0]}.{nums[1] + 1}.0")
            candidates.add(f"{nums[0] + 1}.0.0")
    return any(version_satisfies(c, left) and version_satisfies(c, right) for c in candidates)


def _exact_from_specifier(specifier: str) -> Optional[str]:
    clauses = _clauses(specifier)
    if len(clauses) == 1 and clauses[0][0] in {"==", "==="}:
        return clauses[0][1]
    return None


def _parse_requirement(text: str) -> Optional[tuple[str, str]]:
    text = text.split(";", 1)[0].strip()
    text = re.sub(r"\s+#.*$", "", text).strip()
    if not text or text.startswith(("#", "-", "git+", "http://", "https://")):
        return None
    m = re.match(r"^([A-Za-z0-9_.-]+)(\[[^\]]*\])?\s*(.*)$", text)
    if not m:
        return None
    return m.group(1), m.group(3).strip() or "*"


def _parse_pyproject_fallback(text: str) -> List[str]:
    """Bounded stdlib fallback for Python 3.10 when neither tomllib nor tomli is installed."""
    items: List[str] = []
    section = ""
    in_array = False
    buf = ""
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if not in_array and line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip()
            continue
        if section in {"project", "build-system"} or section.startswith("project.optional-dependencies"):
            if not in_array and re.match(r"^(dependencies|requires|[A-Za-z0-9_-]+)\s*=\s*\[", line):
                buf = line.split("=", 1)[1].strip()
                in_array = True
            elif in_array:
                buf += " " + line
            if in_array and "]" in buf:
                inner = buf[buf.find("[") + 1 : buf.find("]")]
                items.extend(re.findall(r"""['"]([^'"]+)['"]""", inner))
                buf = ""
                in_array = False
    return items


class DependencyAdapter:
    """Single canonical Adapter 1 SCA scanner emitting Core Engine Finding objects."""

    def __init__(
        self,
        provider: Optional[VulnerabilityProvider] = None,
        *,
        max_manifests: int = 500,
        max_manifest_bytes: int = 5_000_000,
    ) -> None:
        self.provider = provider or LocalAdvisoryProvider()
        self.max_manifests = max_manifests
        self.max_manifest_bytes = max_manifest_bytes

    def _manifests(self, requested: Path, result: SCAResult) -> tuple[Path, List[Path]]:
        if requested.is_file():
            if requested.is_symlink():
                result.manifests_skipped += 1
                result.skipped.append({"path": requested.name, "reason": "symlink"})
                return requested.resolve().parent, []
            return requested.resolve().parent, [requested.resolve()]
        root = requested.resolve()
        found: List[Path] = []
        for current, dirs, files in os.walk(requested, topdown=True, followlinks=False):
            current_path = Path(current)
            kept: List[str] = []
            for dname in sorted(dirs):
                child = current_path / dname
                if dname in IGNORED_DIRS or child.is_symlink():
                    result.manifests_skipped += 1
                    result.skipped.append({
                        "path": child.relative_to(requested).as_posix(),
                        "reason": "ignored-or-symlink-directory",
                    })
                else:
                    kept.append(dname)
            dirs[:] = kept
            for name in sorted(files):
                if name in SUPPORTED_MANIFESTS or (name.startswith("requirements") and name.endswith(".txt")):
                    found.append(current_path / name)
        return root, found

    def _parse_manifest(self, root: Path, path: Path) -> List[Dependency]:
        rel = path.relative_to(root).as_posix()
        deps: List[Dependency] = []
        if path.name.startswith("requirements") and path.suffix == ".txt":
            for line in path.read_text(encoding="utf-8", errors="strict").splitlines():
                parsed = _parse_requirement(line)
                if parsed:
                    name, spec = parsed
                    deps.append(Dependency("pypi", _normalize_name(name), spec, rel, _exact_from_specifier(spec)))
        elif path.name == "pyproject.toml":
            text = path.read_text(encoding="utf-8")
            items: List[str] = []
            if _toml_loader is not None:
                data = _toml_loader.loads(text)
                items.extend(data.get("project", {}).get("dependencies", []) or [])
                for group in (data.get("project", {}).get("optional-dependencies") or {}).values():
                    items.extend(group or [])
                items.extend(data.get("build-system", {}).get("requires", []) or [])
            else:
                items = _parse_pyproject_fallback(text)
            for item in items:
                parsed = _parse_requirement(str(item))
                if parsed:
                    name, spec = parsed
                    deps.append(Dependency("pypi", _normalize_name(name), spec, rel, _exact_from_specifier(spec)))
        elif path.name == "package.json":
            data = json.loads(path.read_text(encoding="utf-8"))
            for section in ("dependencies", "devDependencies", "optionalDependencies"):
                for name, spec in (data.get(section) or {}).items():
                    s = str(spec)
                    deps.append(Dependency("npm", _normalize_name(name), s, rel, _exact_from_specifier(s)))
        elif path.name == "package-lock.json":
            data = json.loads(path.read_text(encoding="utf-8"))
            for loc, meta in (data.get("packages") or {}).items():
                if not loc or not isinstance(meta, dict) or not meta.get("version"):
                    continue
                name = loc.rsplit("node_modules/", 1)[-1]
                ver = str(meta["version"])
                deps.append(Dependency("npm", _normalize_name(name), f"=={ver}", rel, ver, direct=False, lockfile=True))
            for name, meta in (data.get("dependencies") or {}).items():
                if isinstance(meta, dict) and meta.get("version"):
                    ver = str(meta["version"])
                    deps.append(Dependency("npm", _normalize_name(name), f"=={ver}", rel, ver, direct=False, lockfile=True))
        elif path.name == "composer.json":
            data = json.loads(path.read_text(encoding="utf-8"))
            for section in ("require", "require-dev"):
                for name, spec in (data.get(section) or {}).items():
                    if name == "php" or name.startswith("ext-"):
                        continue
                    s = str(spec)
                    deps.append(Dependency("packagist", name.lower(), s, rel, _exact_from_specifier(s)))
        elif path.name == "composer.lock":
            data = json.loads(path.read_text(encoding="utf-8"))
            for section in ("packages", "packages-dev"):
                for pkg in (data.get(section) or []):
                    if isinstance(pkg, dict) and pkg.get("name") and pkg.get("version"):
                        ver = str(pkg["version"]).lstrip("v")
                        deps.append(
                            Dependency(
                                "packagist", str(pkg["name"]).lower(), f"=={ver}", rel, ver,
                                direct=False, lockfile=True,
                            )
                        )
        return deps

    def scan_path(self, source_path: str | Path) -> SCAResult:
        requested = Path(source_path)
        if not requested.exists():
            raise FileNotFoundError(f"SCA path does not exist: {source_path}")
        result = SCAResult(
            provider=getattr(self.provider, "name", type(self.provider).__name__),
            network_used=False,
        )
        root, manifests = self._manifests(requested, result)
        seen: set[tuple] = set()
        for manifest in manifests:
            if result.manifests_scanned >= self.max_manifests:
                result.truncated = True
                result.manifests_skipped += 1
                result.skipped.append({"path": manifest.name, "reason": "scan-limit"})
                continue
            try:
                if manifest.is_symlink():
                    raise ValueError("symlink")
                resolved = manifest.resolve()
                resolved.relative_to(root)
                if resolved.stat().st_size > self.max_manifest_bytes:
                    raise ValueError("manifest-too-large")
                parsed = self._parse_manifest(root, resolved)
            except (OSError, UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
                result.manifests_skipped += 1
                reason = str(exc) if isinstance(exc, ValueError) else type(exc).__name__
                result.skipped.append({"path": manifest.name, "reason": reason})
                continue
            result.manifests_scanned += 1
            for dep in parsed:
                key = (dep.ecosystem, dep.name, dep.specifier, dep.manifest)
                if key not in seen:
                    seen.add(key)
                    result.dependencies.append(dep)

        for dep in result.dependencies:
            for advisory in self.provider.advisories_for(dep):
                exact = dep.exact_version
                if exact:
                    if not version_satisfies(exact, advisory.affected):
                        continue
                    confidence = 0.85
                    match_kind = "exact-version-advisory-match"
                else:
                    if not specifiers_overlap(dep.specifier, advisory.affected):
                        continue
                    confidence = 0.60
                    match_kind = "range-overlap-unpinned"
                try:
                    severity = Severity(advisory.severity)
                except ValueError:
                    severity = Severity.HIGH
                adv_id = advisory.advisory_id or advisory.cve_id or "advisory"
                result.findings.append(
                    Finding(
                        type="SCA-VULNERABLE-DEPENDENCY",
                        target=f"{dep.ecosystem}:{dep.name}",
                        parameter=f"{dep.manifest}:{adv_id}",
                        method="SCA",
                        severity=severity,
                        confidence=confidence,
                        cvss_score=advisory.cvss_score,
                        evidence=[
                            f"package={dep.name}; ecosystem={dep.ecosystem}; manifest={dep.manifest}; lockfile={dep.lockfile}; direct={dep.direct}",
                            f"declared={dep.specifier}; exact_version={exact or 'not-pinned'}; match={match_kind}",
                            f"advisory={adv_id}; cve={advisory.cve_id or 'none'}; affected={advisory.affected}; fixed={advisory.fixed_version or 'unknown'}; source={advisory.source}",
                            advisory.summary or "Advisory matched dependency metadata.",
                            "analysis=sca-advisory; authoritative_confirmation=false; requires human review to confirm reachability",
                        ],
                        source="SCA",
                        status=FindingStatus.OPEN,
                        remediation=(
                            f"Upgrade {dep.name} to {advisory.fixed_version} or later and verify compatibility."
                            if advisory.fixed_version
                            else f"Review {dep.name} against {adv_id} and evaluate patched releases."
                        ),
                        cwe_id=advisory.cwe_id,
                        requires_human_review=True,
                    )
                )
        return result

    async def scan(self, source_path: str) -> List[Finding]:
        return self.scan_path(source_path).findings
