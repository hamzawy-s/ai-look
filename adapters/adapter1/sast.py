"""Canonical SAST adapter for Adapter 1 (zero-dep built-in + optional Semgrep).

Built-in offline engine (target code is NEVER executed):
- Python intra-file AST taint analyzer (SQLi, CMDi, code injection, unsafe
  deserialization, path traversal, SSRF, hardcoded secrets with redaction,
  weak hash). Adapted and hardened from Bodaxxt/ai-look.
- Bounded intra-line static pattern checks for JS/TS and PHP (documented as
  basic pattern checks, not full AST taint analysis).

Optional external engine (disabled by default):
- ``SemgrepEngine`` invokes ``semgrep --json --metrics=off`` with a strict
  timeout and fails explicitly if requested when ``semgrep`` is absent.

Core Engine contract (``core_engine.py`` is NOT modified):
- ``method = "SAST"`` and ``source = "SAST"``
- ``target`` = repo-relative POSIX path (NEVER a temporary workspace path)
- ``parameter`` = ``f"{rule_id}:L{line}:{sink}"`` (distinct per location and
  invariant across temp workspace names)
- ``status = FindingStatus.OPEN`` and ``requires_human_review = True`` ALWAYS
- Secret literals are redacted in evidence snippets
"""
from __future__ import annotations

import ast
import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence

from core_engine import Finding, FindingStatus, Severity

IGNORED_DIRS = frozenset({
    ".git", ".hg", ".svn", ".venv", ".venv-qlora", "venv", "env", "__pycache__",
    "node_modules", "vendor", "dist", "build", ".tox", ".mypy_cache",
    ".pytest_cache", "site-packages",
})

SECRET_NAME_RE = re.compile(
    r"(password|passwd|pwd|api[_-]?key|secret|token|private[_-]?key|access[_-]?key)",
    re.IGNORECASE,
)
PLACEHOLDERS = frozenset({
    "", "changeme", "change-me", "example", "placeholder", "your-password",
    "your_api_key", "xxxxxxxx", "********", "password", "secret", "token",
})
SANITIZERS = frozenset({
    "int", "float", "bool", "len", "shlex.quote", "html.escape",
    "urllib.parse.quote", "urllib.parse.quote_plus", "bleach.clean",
})
REQUEST_ATTRS = frozenset({
    "args", "form", "values", "json", "data", "headers", "cookies",
    "files", "query_params", "path_params", "body",
})

# Bounded intra-line patterns for JS/TS and PHP (honestly documented as basic checks)
_JS_PATTERNS: tuple[tuple[str, str, str, Severity, str, str], ...] = (
    (
        "SAST-JS-EVAL", "Dynamic eval/Function", "CWE-95", Severity.HIGH,
        r"\b(?:eval|new\s+Function)\s*\(",
        "Avoid eval/new Function; use safe parsing or explicit dispatch.",
    ),
    (
        "SAST-JS-CMDI", "child_process command execution", "CWE-78", Severity.HIGH,
        r"\bchild_process\.(?:exec|execSync)\s*\(",
        "Use execFile/spawn with an argument array and shell=false.",
    ),
    (
        "SAST-JS-XSS-DOM", "Unsafe DOM HTML sink", "CWE-79", Severity.MEDIUM,
        r"\b(?:innerHTML|outerHTML)\s*=|document\.write\s*\(",
        "Use textContent or sanitize HTML before rendering.",
    ),
)

_PHP_PATTERNS: tuple[tuple[str, str, str, Severity, str, str], ...] = (
    (
        "SAST-PHP-EVAL", "Dynamic PHP eval", "CWE-95", Severity.HIGH,
        r"\beval\s*\(",
        "Remove eval() and replace with safe explicit logic.",
    ),
    (
        "SAST-PHP-CMDI", "PHP shell execution", "CWE-78", Severity.HIGH,
        r"\b(?:system|shell_exec|passthru|exec)\s*\(.*\$",
        "Avoid shell execution with dynamic input; validate and escape arguments.",
    ),
    (
        "SAST-PHP-SQLI", "Dynamic PHP SQL query", "CWE-89", Severity.HIGH,
        r"\b(?:mysqli_query|mysql_query)\s*\([^)]*\.\s*\$|\b(?:mysqli_query|mysql_query)\s*\([^)]*\"[^\"]*\$",
        "Use prepared statements with bound parameters.",
    ),
)

_SECRET_LITERAL_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|api[_-]?key|secret|token|private[_-]?key|access[_-]?key)\b(\s*[:=]\s*)(['\"]).*?\3"
)
_BEARER_RE = re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{8,}")


def redact_snippet(line: str) -> str:
    """Redact credential-like assignments and bearer tokens from evidence lines."""
    clean = _SECRET_LITERAL_RE.sub(r"\1\2\3<redacted>\3", (line or "").strip())
    clean = _BEARER_RE.sub(r"\1<redacted>", clean)
    return clean[:240]


def _dotted(node: ast.AST) -> str:
    parts: List[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return ""


def _make_sast_finding(
    *,
    rel_path: str,
    line_no: int,
    rule_id: str,
    title: str,
    cwe: Optional[str],
    severity: Severity,
    confidence: float,
    sink: str,
    snippet: str,
    remediation: str,
    engine: str,
) -> Finding:
    # Enforce canonical invariant fingerprint inputs & human-review requirement
    return Finding(
        type=rule_id,
        target=rel_path,
        parameter=f"{rule_id}:L{max(1, int(line_no))}:{sink}",
        method="SAST",
        severity=severity,
        confidence=max(0.1, min(0.95, float(confidence))),
        evidence=[
            f"rule={rule_id}; title={title}; file={rel_path}; line={line_no}; sink={sink}",
            f"snippet={redact_snippet(snippet)}",
            f"analysis={engine}; authoritative_confirmation=false; target code was not executed",
        ],
        source="SAST",
        status=FindingStatus.OPEN,
        remediation=remediation,
        cwe_id=cwe,
        requires_human_review=True,
    )


class _PythonASTAnalyzer(ast.NodeVisitor):
    def __init__(self, *, rel_path: str, source: str) -> None:
        self.rel = rel_path
        self.lines = source.splitlines()
        self.findings: List[Finding] = []
        self.aliases: Dict[str, str] = {}
        self.tainted: set[str] = set()
        self._seen: set[tuple[str, int, str]] = set()

    def _resolved(self, node: ast.AST) -> str:
        name = _dotted(node)
        if not name:
            return ""
        first, _, rest = name.partition(".")
        base = self.aliases.get(first, first)
        return f"{base}.{rest}" if rest else base

    def _is_source(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Call):
            if self._resolved(node.func) in {"input", "os.getenv", "os.environ.get"}:
                return True
            if isinstance(node.func, ast.Attribute) and node.func.attr in {"get", "getlist"}:
                return self._is_source(node.func.value)
        name = _dotted(node)
        if name in {"sys.argv", "os.environ"}:
            return True
        parts = name.split(".")
        return len(parts) >= 2 and parts[-2] == "request" and parts[-1] in REQUEST_ATTRS

    def _tainted_expr(self, node: Optional[ast.AST]) -> bool:
        if node is None:
            return False
        if self._is_source(node):
            return True
        if isinstance(node, ast.Name):
            return node.id in self.tainted
        if isinstance(node, ast.Call):
            if self._resolved(node.func) in SANITIZERS:
                return False
            return any(self._tainted_expr(a) for a in node.args) or any(
                self._tainted_expr(k.value) for k in node.keywords
            )
        return any(self._tainted_expr(c) for c in ast.iter_child_nodes(node))

    def _dynamic_expr(self, node: Optional[ast.AST]) -> bool:
        if node is None or isinstance(node, ast.Constant):
            return False
        if isinstance(node, ast.JoinedStr):
            return any(not isinstance(v, ast.Constant) for v in node.values)
        if isinstance(node, ast.BinOp):
            return not (isinstance(node.left, ast.Constant) and isinstance(node.right, ast.Constant))
        if isinstance(node, ast.Call):
            return _dotted(node.func).endswith((".format", ".format_map")) or self._tainted_expr(node)
        return self._tainted_expr(node)

    def _add(
        self,
        node: ast.AST,
        *,
        rule: str,
        title: str,
        cwe: str,
        severity: Severity,
        confidence: float,
        sink: str,
        remediation: str,
    ) -> None:
        line_no = int(getattr(node, "lineno", 1))
        key = (rule, line_no, sink)
        if key in self._seen:
            return
        self._seen.add(key)
        snippet = self.lines[line_no - 1] if 0 < line_no <= len(self.lines) else ""
        self.findings.append(
            _make_sast_finding(
                rel_path=self.rel,
                line_no=line_no,
                rule_id=rule,
                title=title,
                cwe=cwe,
                severity=severity,
                confidence=confidence,
                sink=sink,
                snippet=snippet,
                remediation=remediation,
                engine="python-ast-intra-file",
            )
        )

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            self.aliases[alias.asname or alias.name.split(".")[0]] = alias.name
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        for alias in node.names:
            full = f"{node.module}.{alias.name}" if node.module else alias.name
            self.aliases[alias.asname or alias.name] = full
        self.generic_visit(node)

    def _check_secret(self, targets: Iterable[ast.AST], value: ast.AST) -> None:
        if not isinstance(value, ast.Constant) or not isinstance(value.value, str):
            return
        if len(value.value) < 8 or value.value.strip().lower() in PLACEHOLDERS:
            return
        for target in targets:
            leaf = _dotted(target).rsplit(".", 1)[-1]
            if leaf and SECRET_NAME_RE.search(leaf):
                self._add(
                    value,
                    rule="SAST-HARDCODED-SECRET",
                    title="Hardcoded secret",
                    cwe="CWE-798",
                    severity=Severity.HIGH,
                    confidence=0.85,
                    sink=leaf,
                    remediation="Move the secret to an environment variable or secret manager and rotate it.",
                )

    def _assign_taint(self, targets: Iterable[ast.AST], value: ast.AST) -> None:
        tainted = self._tainted_expr(value)
        for target in targets:
            for child in ast.walk(target):
                if isinstance(child, ast.Name) and isinstance(child.ctx, ast.Store):
                    (self.tainted.add if tainted else self.tainted.discard)(child.id)

    def visit_Assign(self, node: ast.Assign) -> None:
        self._check_secret(node.targets, node.value)
        self.generic_visit(node)
        self._assign_taint(node.targets, node.value)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None:
            self._check_secret([node.target], node.value)
            self.generic_visit(node)
            self._assign_taint([node.target], node.value)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        self.generic_visit(node)
        if self._tainted_expr(node.value) and isinstance(node.target, ast.Name):
            self.tainted.add(node.target.id)

    def _visit_func(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        outer = set(self.tainted)
        for child in node.body:
            self.visit(child)
        self.tainted = outer

    visit_FunctionDef = _visit_func
    visit_AsyncFunctionDef = _visit_func

    def visit_Call(self, node: ast.Call) -> None:
        name = self._resolved(node.func)
        leaf = name.rsplit(".", 1)[-1]
        first = node.args[0] if node.args else None
        tainted = self._tainted_expr(first)
        dynamic = self._dynamic_expr(first)
        keywords = {kw.arg: kw.value for kw in node.keywords if kw.arg}

        if leaf in {"execute", "executemany", "executescript"} and first is not None and dynamic:
            self._add(
                node,
                rule="SAST-SQL-INJECTION",
                title="Dynamic SQL execution",
                cwe="CWE-89",
                severity=Severity.HIGH,
                confidence=0.9 if tainted else 0.72,
                sink=leaf,
                remediation="Use a constant query with bound parameters; never interpolate input into SQL.",
            )
        elif name in {"os.system", "os.popen"} or (
            name.startswith("subprocess.")
            and leaf in {"run", "Popen", "call", "check_call", "check_output", "getoutput", "getstatusoutput"}
        ):
            shell = isinstance(keywords.get("shell"), ast.Constant) and keywords["shell"].value is True
            list_tainted = isinstance(first, (ast.List, ast.Tuple)) and any(
                self._tainted_expr(e) for e in first.elts
            )
            if (shell and dynamic) or (name in {"os.system", "os.popen"} and dynamic) or list_tainted:
                self._add(
                    node,
                    rule="SAST-COMMAND-INJECTION",
                    title="Dynamic command execution",
                    cwe="CWE-78",
                    severity=Severity.HIGH,
                    confidence=0.9 if (tainted or list_tainted) else 0.72,
                    sink=name,
                    remediation="Use an argument list with shell=False and allowlist validated values.",
                )
        elif name in {"eval", "exec"} and first is not None and dynamic:
            self._add(
                node,
                rule="SAST-CODE-INJECTION",
                title="Dynamic eval/exec",
                cwe="CWE-95",
                severity=Severity.HIGH,
                confidence=0.9 if tainted else 0.75,
                sink=name,
                remediation="Remove eval/exec; use a safe parser or allowlisted dispatch.",
            )
        elif name in {
            "pickle.loads", "pickle.load", "marshal.loads", "marshal.load",
            "dill.loads", "cloudpickle.loads",
        }:
            self._add(
                node,
                rule="SAST-UNSAFE-DESERIALIZATION",
                title="Unsafe deserialization",
                cwe="CWE-502",
                severity=Severity.HIGH,
                confidence=0.88 if tainted else 0.80,
                sink=name,
                remediation="Use JSON or another data-only format, or verify a cryptographic signature first.",
            )
        elif name == "yaml.load":
            loader = keywords.get("Loader")
            loader_name = self._resolved(loader) if loader is not None else ""
            if "SafeLoader" not in loader_name:
                self._add(
                    node,
                    rule="SAST-UNSAFE-DESERIALIZATION",
                    title="Unsafe YAML load",
                    cwe="CWE-502",
                    severity=Severity.HIGH,
                    confidence=0.82,
                    sink=name,
                    remediation="Use yaml.safe_load or pass Loader=yaml.SafeLoader.",
                )
        elif name in {"open", "io.open", "os.open"} or leaf in {"send_file", "send_from_directory"}:
            if first is not None and (tainted or dynamic):
                self._add(
                    node,
                    rule="SAST-PATH-TRAVERSAL",
                    title="Dynamic file path access",
                    cwe="CWE-22",
                    severity=Severity.HIGH,
                    confidence=0.88 if tainted else 0.65,
                    sink=name or leaf,
                    remediation="Resolve under an allowlisted base directory and reject path escapes.",
                )
        elif name in {
            "requests.get", "requests.post", "requests.put", "requests.patch",
            "requests.delete", "requests.head", "requests.request",
            "httpx.get", "httpx.post", "httpx.request", "urllib.request.urlopen",
        }:
            url_arg = first or keywords.get("url")
            if url_arg is not None and self._tainted_expr(url_arg):
                self._add(
                    node,
                    rule="SAST-SSRF",
                    title="User-controlled outbound URL",
                    cwe="CWE-918",
                    severity=Severity.HIGH,
                    confidence=0.85,
                    sink=name,
                    remediation="Allowlist scheme/host/port and block private or link-local addresses.",
                )
        elif name in {"hashlib.md5", "hashlib.sha1"}:
            flag = keywords.get("usedforsecurity")
            if not (isinstance(flag, ast.Constant) and flag.value is False):
                self._add(
                    node,
                    rule="SAST-WEAK-HASH",
                    title="Weak cryptographic hash",
                    cwe="CWE-327",
                    severity=Severity.MEDIUM,
                    confidence=0.70,
                    sink=name,
                    remediation="Use SHA-256+ for integrity and Argon2/bcrypt for password hashing.",
                )
        self.generic_visit(node)


def _scan_regex_rules(
    rel_path: str,
    source: str,
    patterns: Sequence[tuple[str, str, str, Severity, str, str]],
    engine: str,
) -> List[Finding]:
    findings: List[Finding] = []
    for line_no, line in enumerate(source.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("//", "/*", "*", "#")):
            continue
        for rule_id, title, cwe, sev, regex, remediation in patterns:
            if re.search(regex, stripped):
                findings.append(
                    _make_sast_finding(
                        rel_path=rel_path,
                        line_no=line_no,
                        rule_id=rule_id,
                        title=title,
                        cwe=cwe,
                        severity=sev,
                        confidence=0.60,
                        sink=rule_id.lower(),
                        snippet=stripped,
                        remediation=remediation,
                        engine=engine,
                    )
                )
    return findings


@dataclass
class SASTResult:
    findings: List[Finding] = field(default_factory=list)
    files_scanned: int = 0
    files_skipped: int = 0
    bytes_scanned: int = 0
    skipped: List[Dict[str, str]] = field(default_factory=list)
    engines_used: List[str] = field(default_factory=lambda: ["builtin-python-ast-and-patterns"])
    truncated: bool = False

    def summary(self) -> Dict[str, Any]:
        return {
            "files_scanned": self.files_scanned,
            "files_skipped": self.files_skipped,
            "bytes_scanned": self.bytes_scanned,
            "engines_used": list(self.engines_used),
            "truncated": self.truncated,
            "finding_count": len(self.findings),
            "authoritative_confirmation": False,
            "target_code_executed": False,
            "skipped": self.skipped[:50],
        }


class SemgrepEngine:
    """Optional isolated Semgrep backend (disabled by default; never in core CI)."""

    def __init__(self, *, config: str = "auto", timeout_seconds: int = 60, executable: Optional[str] = None) -> None:
        self.config = config
        self.timeout_seconds = max(5, int(timeout_seconds))
        self.executable = executable

    def is_available(self) -> bool:
        return bool(self.executable or shutil.which("semgrep"))

    def scan_root(self, root: Path) -> List[Finding]:
        exe = self.executable or shutil.which("semgrep")
        if not exe:
            raise RuntimeError("semgrep_binary_unavailable: install optional requirements-adapter1.txt")
        cmd = [
            exe, "--json", "--metrics=off", "--no-git-ignore",
            "--config", self.config, str(root),
        ]
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=self.timeout_seconds,
            check=False,
        )
        if proc.returncode not in (0, 1):
            raise RuntimeError(f"semgrep_failed:returncode={proc.returncode}")
        data = json.loads(proc.stdout or "{}")
        findings: List[Finding] = []
        root_resolved = root.resolve()
        for row in data.get("results") or []:
            raw_path = Path(str(row.get("path") or ""))
            try:
                rel = raw_path.resolve().relative_to(root_resolved).as_posix()
            except ValueError:
                rel = raw_path.name
            start_line = int((row.get("start") or {}).get("line") or 1)
            extra = row.get("extra") or {}
            rule_id = str(row.get("check_id") or "SEMGREP-RULE")
            sev_raw = str(extra.get("severity") or "WARNING").upper()
            severity = {
                "ERROR": Severity.HIGH,
                "CRITICAL": Severity.CRITICAL,
                "WARNING": Severity.MEDIUM,
                "INFO": Severity.LOW,
            }.get(sev_raw, Severity.MEDIUM)
            cwe = None
            meta_cwe = (extra.get("metadata") or {}).get("cwe")
            if isinstance(meta_cwe, list) and meta_cwe:
                m = re.search(r"CWE-\d+", str(meta_cwe[0]), re.IGNORECASE)
                cwe = m.group(0).upper() if m else None
            elif isinstance(meta_cwe, str):
                m = re.search(r"CWE-\d+", meta_cwe, re.IGNORECASE)
                cwe = m.group(0).upper() if m else None
            findings.append(
                _make_sast_finding(
                    rel_path=rel,
                    line_no=start_line,
                    rule_id=rule_id,
                    title=str(extra.get("message") or rule_id)[:140],
                    cwe=cwe,
                    severity=severity,
                    confidence=0.75,
                    sink=rule_id.rsplit(".", 1)[-1],
                    snippet=str(extra.get("lines") or ""),
                    remediation=str(extra.get("fix") or "Review static finding and apply safe remediation."),
                    engine="semgrep-optional",
                )
            )
        return findings


class SASTAdapter:
    """Single canonical Adapter 1 SAST runner emitting Core Engine Finding objects."""

    SUPPORTED_EXTENSIONS = frozenset({".py", ".js", ".jsx", ".ts", ".tsx", ".php"})

    def __init__(
        self,
        *,
        max_files: int = 2000,
        max_file_bytes: int = 1_000_000,
        max_total_bytes: int = 50_000_000,
        enable_semgrep: bool = False,
        semgrep_engine: Optional[SemgrepEngine] = None,
    ) -> None:
        self.max_files = max_files
        self.max_file_bytes = max_file_bytes
        self.max_total_bytes = max_total_bytes
        self.enable_semgrep = bool(enable_semgrep)
        self.semgrep_engine = semgrep_engine or SemgrepEngine()

    def scan_path(self, source_path: str | Path) -> SASTResult:
        requested = Path(source_path)
        if not requested.exists():
            raise FileNotFoundError(f"SAST path does not exist: {source_path}")
        root = requested.resolve() if requested.is_dir() else requested.resolve().parent
        result = SASTResult()
        candidates: List[Path] = []

        if requested.is_file():
            if requested.is_symlink():
                result.files_skipped = 1
                result.skipped.append({"path": requested.name, "reason": "symlink"})
                return result
            candidates = [requested.resolve()]
        else:
            for current, dirs, files in os.walk(requested, topdown=True, followlinks=False):
                current_path = Path(current)
                kept: List[str] = []
                for dirname in sorted(dirs):
                    child = current_path / dirname
                    rel = child.relative_to(requested).as_posix()
                    if dirname in IGNORED_DIRS:
                        result.files_skipped += 1
                        result.skipped.append({"path": rel, "reason": "ignored-directory"})
                    elif child.is_symlink():
                        result.files_skipped += 1
                        result.skipped.append({"path": rel, "reason": "symlink-directory"})
                    else:
                        kept.append(dirname)
                dirs[:] = kept
                for fname in sorted(files):
                    ext = Path(fname).suffix.lower()
                    if ext in self.SUPPORTED_EXTENSIONS:
                        candidates.append(current_path / fname)

        for path in candidates:
            if result.files_scanned >= self.max_files or result.bytes_scanned >= self.max_total_bytes:
                result.truncated = True
                result.files_skipped += 1
                result.skipped.append({"path": path.name, "reason": "scan-limit"})
                continue
            try:
                if path.is_symlink():
                    raise ValueError("symlink")
                resolved = path.resolve()
                rel = resolved.relative_to(root).as_posix()
                if resolved.stat().st_size > self.max_file_bytes:
                    raise ValueError("file-too-large")
                raw = resolved.read_bytes()
                if b"\x00" in raw[:8192]:
                    raise ValueError("binary")
                source = raw.decode("utf-8")
            except (OSError, UnicodeDecodeError, ValueError) as exc:
                result.files_skipped += 1
                reason = str(exc) if isinstance(exc, ValueError) else type(exc).__name__
                result.skipped.append({"path": path.name, "reason": reason})
                continue

            ext = resolved.suffix.lower()
            if ext == ".py":
                try:
                    tree = ast.parse(source, filename=rel)
                except SyntaxError:
                    result.files_skipped += 1
                    result.skipped.append({"path": rel, "reason": "SyntaxError"})
                    continue
                analyzer = _PythonASTAnalyzer(rel_path=rel, source=source)
                analyzer.visit(tree)
                result.findings.extend(analyzer.findings)
            elif ext in {".js", ".jsx", ".ts", ".tsx"}:
                result.findings.extend(
                    _scan_regex_rules(rel, source, _JS_PATTERNS, "js-pattern-intraline")
                )
            elif ext == ".php":
                result.findings.extend(
                    _scan_regex_rules(rel, source, _PHP_PATTERNS, "php-pattern-intraline")
                )
            result.files_scanned += 1
            result.bytes_scanned += len(raw)

        if self.enable_semgrep:
            result.findings.extend(self.semgrep_engine.scan_root(root))
            result.engines_used.append("semgrep-optional")

        return result

    async def scan(self, source_path: str) -> List[Finding]:
        return self.scan_path(source_path).findings
