"""Governed external Nuclei observation adapter (Phase 19).

Nuclei runs as a pinned, disposable Docker scanner container on the lab
loopback network only: no privileged mode, no Docker socket, no host mounts,
read-only rootfs, capabilities dropped, CPU/memory/PID limits, template
execution bounded by an explicit timeout and rate limit, interactsh/callback
features disabled, and intrusive template classes excluded by tag.

Security contract:
* Fixed executable (resolved ``docker`` path) and fixed argv array --
  ``shell=False`` always; no model/planner input can alter the command.
* The requested target URL must pass the caller's ScopeEngine first, and its
  published loopback port must map to a known lab service; the scanner only
  ever talks to that service name inside the isolated lab network.
* Output is parsed as untrusted observations. Nuclei results NEVER create
  Findings here: they are returned as observations for correlation and
  deterministic revalidation through the canonical RequestEngine pipeline.
* Output size, observation count, and per-field lengths are capped; URLs and
  extracted values are redacted/registered with the redaction store.
* Scanner-internal requests cannot be counted by the shared BudgetManager
  per-request; the ToolRegistry budget gate still applies at invocation and
  the runner records an upper-bound estimate (rate x timeout) in its result.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from adapters.shared.ai.secrets import register_redaction_secret

from .redaction import redact_url
from .tool_registry import ToolExecutionResult, ToolInputBase, ToolRiskLevel, ToolSpec
from .approvals import ApprovalLevel
from .models import TestOutcome

NUCLEI_IMAGE = "projectdiscovery/nuclei:v3.11.1"
LAB_NETWORK = "lab_ailook_lab_loopback"
# Published loopback port -> (in-network service, in-network port)
SERVICE_MAP: Dict[int, Tuple[str, int]] = {
    13000: ("juice-shop", 3000),
    19000: ("waf-proxy", 8080),
    18080: ("webgoat", 8080),
    18081: ("dvwa", 80),
    18888: ("crapi-web", 80),
}
_PROFILES: Dict[str, Tuple[str, ...]] = {
    "exposure-misconfig": ("exposure", "misconfiguration"),
}
_EXCLUDE_TAGS = "dos,bruteforce,fuzz,intrusive,code,headless,dns,network,ssl,file,websocket,javascript"


@dataclass(frozen=True)
class NucleiObservation:
    template_id: str
    name: str
    severity: str
    service: str
    matched_at: str
    matcher_name: str = ""

    def as_dict(self) -> Dict[str, str]:
        return {
            "template_id": self.template_id,
            "name": self.name,
            "severity": self.severity,
            "service": self.service,
            "matched_at": self.matched_at,
            "matcher_name": self.matcher_name,
            "kind": "EXTERNAL_OBSERVATION_NOT_VERIFIED",
        }


@dataclass
class NucleiRunResult:
    status: str  # OK | ERROR | TIMEOUT | DENIED_SCOPE | DENIED_UNSUPPORTED_TARGET
    observations: List[NucleiObservation] = field(default_factory=list)
    summary: str = ""
    invalid_lines: int = 0
    truncated: bool = False
    requests_upper_bound: int = 0

    def as_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status,
            "summary": self.summary,
            "observations": [o.as_dict() for o in self.observations],
            "invalid_lines": self.invalid_lines,
            "truncated": self.truncated,
            "requests_upper_bound": self.requests_upper_bound,
            "image": NUCLEI_IMAGE,
        }


CommandRunner = Callable[[List[str], float], Tuple[int, bytes]]


def _default_runner(argv: List[str], timeout: float) -> Tuple[int, bytes]:
    env = {"PATH": os.environ.get("PATH", "")}
    proc = subprocess.run(
        argv, shell=False, timeout=timeout, capture_output=True, env=env,
    )
    return proc.returncode, proc.stdout or b""


class NucleiInput(ToolInputBase):
    url: str
    profile: str = "exposure-misconfig"


class NucleiRunner:
    """Bounded, scope-gated Nuclei execution returning untrusted observations."""

    def __init__(
        self,
        scope_engine: Any,
        *,
        command_runner: Optional[CommandRunner] = None,
        docker_executable: Optional[str] = "docker",
        image: str = NUCLEI_IMAGE,
        timeout_seconds: float = 120.0,
        rate_limit: int = 5,
        max_output_bytes: int = 1_048_576,
        max_observations: int = 200,
    ) -> None:
        self.scope_engine = scope_engine
        self._runner = command_runner or _default_runner
        self.docker_executable = (
            docker_executable if command_runner is not None
            else (shutil.which(docker_executable) if docker_executable else None)
        )
        self.image = image
        self.timeout_seconds = max(1.0, float(timeout_seconds))
        self.rate_limit = max(1, int(rate_limit))
        self.max_output_bytes = max(1024, int(max_output_bytes))
        self.max_observations = max(1, int(max_observations))

    # -- target validation -------------------------------------------------
    def _map_target(self, url: str) -> Tuple[Optional[str], Optional[str]]:
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            return None, "unsupported scheme (loopback lab targets are http)"
        host = (parsed.hostname or "").lower()
        if host not in ("127.0.0.1", "localhost", "::1"):
            return None, "external tool limited to loopback lab targets"
        if self.scope_engine is None:
            return None, "missing ScopeEngine (fail-closed)"
        try:
            if not self.scope_engine.is_authorized(url, "GET"):
                return None, "scope rejected target"
        except Exception:
            return None, "scope rejected target"
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        mapped = SERVICE_MAP.get(port)
        if mapped is None:
            return None, f"published port {port} is not a mapped lab service"
        service, svc_port = mapped
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        return f"http://{service}:{svc_port}{path}", None

    def build_argv(self, mapped_url: str, tags: Tuple[str, ...]) -> List[str]:
        return [
            self.docker_executable or "docker", "run", "--rm",
            "--network", LAB_NETWORK,
            "--read-only",
            "-v", "lab_nuclei_templates:/tmp/nuclei-templates",
            "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges:true",
            "--memory", "512m", "--cpus", "1", "--pids-limit", "128",
            "-e", "HOME=/tmp",
            self.image,
            "-u", mapped_url,
            "-jsonl", "-silent", "-nc",
            "-duc", "-no-interactsh",
            "-rate-limit", str(self.rate_limit),
            "-concurrency", "5",
            "-timeout", "5", "-retries", "0",
            "-tags", ",".join(tags),
            "-exclude-tags", _EXCLUDE_TAGS,
        ]

    # -- execution ----------------------------------------------------------
    def run(self, url: str, profile: str = "exposure-misconfig") -> NucleiRunResult:
        mapped_url, denial = self._map_target(url)
        if mapped_url is None:
            status = "DENIED_UNSUPPORTED_TARGET" if "not a mapped" in (denial or "") or "loopback" in (denial or "") or "scheme" in (denial or "") else "DENIED_SCOPE"
            return NucleiRunResult(status=status, summary=denial or "denied")
        tags = _PROFILES.get(profile)
        if tags is None:
            return NucleiRunResult(status="ERROR", summary=f"unknown profile {profile!r}")
        if not self.docker_executable and self._runner is _default_runner:
            return NucleiRunResult(status="ERROR", summary="docker executable not found")
        argv = self.build_argv(mapped_url, tags)
        upper = int(self.rate_limit * self.timeout_seconds) + 10
        try:
            _exit, out = self._runner(argv, self.timeout_seconds)
        except subprocess.TimeoutExpired:
            return NucleiRunResult(status="TIMEOUT", summary=f"nuclei exceeded {self.timeout_seconds:.0f}s timeout (killed)",
                                   requests_upper_bound=upper)
        except Exception as exc:  # missing binary, spawn failure, ...
            return NucleiRunResult(status="ERROR", summary=f"scanner execution failed: {type(exc).__name__}")
        truncated = len(out) > self.max_output_bytes
        observations, invalid = self._parse(out[: self.max_output_bytes])
        return NucleiRunResult(
            status="OK",
            observations=observations,
            summary=f"{len(observations)} deduplicated observation(s) from {self.image}",
            invalid_lines=invalid,
            truncated=truncated,
            requests_upper_bound=upper,
        )

    def _parse(self, raw: bytes) -> Tuple[List[NucleiObservation], int]:
        observations: List[NucleiObservation] = []
        seen = set()
        invalid = 0
        text = raw.decode("utf-8", errors="replace")
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except Exception:
                invalid += 1
                continue
            if not isinstance(obj, dict) or "template-id" not in obj:
                invalid += 1
                continue
            info = obj.get("info") or {}
            matched = redact_url(str(obj.get("matched-at") or obj.get("host") or ""))[:300]
            service = str(obj.get("host") or "").split(":")[0][:80]
            for val in (obj.get("extracted-results") or [])[:5]:
                if isinstance(val, str) and val:
                    register_redaction_secret(val)
            key = (str(obj.get("template-id")), service, matched)
            if key in seen:
                continue
            seen.add(key)
            observations.append(NucleiObservation(
                template_id=str(obj.get("template-id"))[:120],
                name=str(info.get("name") or "")[:200],
                severity=str(info.get("severity") or "unknown")[:30],
                service=service,
                matched_at=matched,
                matcher_name=str(obj.get("matcher-name") or "")[:80],
            ))
            if len(observations) >= self.max_observations:
                break
        return observations, invalid


def build_nuclei_tool_spec(runner: NucleiRunner) -> ToolSpec:
    """ToolSpec whose handler returns observations only -- never findings."""

    async def _handler(_ctx: Any, inp: NucleiInput) -> ToolExecutionResult:
        result = runner.run(inp.url, profile=inp.profile)
        if result.status == "OK":
            return ToolExecutionResult(
                tool_id="external.nuclei.observe", status="OK",
                coverage_outcome=TestOutcome.SKIPPED, requests_spent=0,
                summary=result.summary,
                data=result.as_dict(),
            )
        status = "DENIED" if result.status.startswith("DENIED") else "ERROR"
        outcome = TestOutcome.BLOCKED if status == "DENIED" else TestOutcome.ERROR
        return ToolExecutionResult(
            tool_id="external.nuclei.observe", status=status,
            coverage_outcome=outcome, requests_spent=0,
            summary=result.summary, data=result.as_dict(),
        )

    return ToolSpec(
        tool_id="external.nuclei.observe",
        purpose=("Governed Nuclei observation run (pinned scanner container, lab loopback only); "
                 "observations are untrusted hypotheses and never create findings"),
        risk_level=ToolRiskLevel.SAFE_ACTIVE,
        approval_level=ApprovalLevel.OPERATOR_REQUIRED,
        input_schema=NucleiInput,
        scope_extractor=lambda i: [(i.url, "GET")],
        # Value of workers.RECON_DISCOVERY_WORKER (kept literal to avoid a cycle).
        allowed_worker_roles=("RECON_DISCOVERY_WORKER",),
        estimated_requests=1,
        supported_evidence_types=("OBSERVATION",),
        handler=_handler,
    )
