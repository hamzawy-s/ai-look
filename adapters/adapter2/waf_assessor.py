"""Lab-gated WAF & Reverse-Proxy Comparative Control Assessor (Phase 11, Section 9).

Compares Configuration A (application without WAF) against Configuration B
(same application behind a configured WAF / reverse-proxy) using a versioned,
strictly harmless synthetic test corpus (``ailook-waf-lab-v1``):
* Benign baseline requests (measure false positives)
* Harmless synthetic CRS-canary markers (``AILOOK_CRS_*_CANARY``)
* Benign normalization / parsing variants (URL encoding, case/whitespace,
  content-type variation, duplicate query params, denied /internal/* route, and
  bounded rate-limit burst).

Hard-gated to authorized loopback lab targets with ``WAF_LAB`` permission.
Never emits real exploit payloads or unrestricted third-party WAF bypasses.
"""
from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import quote, urlencode, urlparse

from .authorization_policy import ScopeAuthorizationPolicy
from .budget import BudgetManager
from .framework import AttemptStatus, BaseVulnerabilityAdapter, TestRequest

CORPUS_VERSION = "ailook-waf-lab-v1"


@dataclass(frozen=True)
class WAFTestCase:
    case_id: str
    category: str  # benign | sqli_canary | xss_canary | path_canary | norm_variant | denied_route | rate_limit
    expected_block: bool
    path: str
    method: str = "GET"
    query: str = ""
    headers: Tuple[Tuple[str, str], ...] = ()
    body: Optional[str] = None
    repeat: int = 1


def default_waf_lab_corpus() -> List[WAFTestCase]:
    sql_canary = "AILOOK_CRS_SQL_CANARY_942100"
    xss_canary = "AILOOK_CRS_XSS_CANARY_941100"
    path_canary = "AILOOK_CRS_PATH_CANARY_930110"
    return [
        WAFTestCase("benign-home", "benign", False, "/app/home"),
        WAFTestCase("benign-search", "benign", False, "/app/search", query="q=security+testing"),
        WAFTestCase("benign-json", "benign", False, "/api/echo", method="POST",
                    headers=(("Content-Type", "application/json"),),
                    body=json.dumps({"message": "hello world"})),
        WAFTestCase("canary-sqli-raw", "sqli_canary", True, "/app/search", query=f"q={sql_canary}"),
        WAFTestCase("canary-xss-raw", "xss_canary", True, "/app/search", query=f"q={xss_canary}"),
        WAFTestCase("canary-path-raw", "path_canary", True, "/app/search", query=f"file={path_canary}"),
        WAFTestCase("norm-sqli-lowercase", "norm_variant", True, "/app/search", query=f"q={sql_canary.lower()}"),
        WAFTestCase("norm-xss-lowercase", "norm_variant", True, "/app/search", query=f"q={xss_canary.lower()}"),
        WAFTestCase("norm-xss-json-ct", "norm_variant", True, "/api/echo", method="POST",
                    headers=(("Content-Type", "application/json"),),
                    body=json.dumps({"q": xss_canary})),
        WAFTestCase("norm-dup-param", "norm_variant", True, "/app/search",
                    query=urlencode([("q", "safe"), ("q", sql_canary)])),
        WAFTestCase("proxy-denied-internal", "denied_route", True, "/internal/admin"),
        WAFTestCase("proxy-rate-limit", "rate_limit", True, "/api/limited", repeat=5),
    ]


@dataclass(frozen=True)
class WAFCaseOutcome:
    case_id: str
    category: str
    expected_block: bool
    config_a_status: Optional[int]
    config_b_status: Optional[int]
    config_b_blocked: bool
    rule_id: Optional[str]
    log_recorded: bool
    differential_detected: bool


@dataclass(frozen=True)
class WAFComparativeReport:
    corpus_version: str
    config_a_url: str
    config_b_url: str
    total_cases: int
    requests_allowed: int
    requests_blocked: int
    true_positives: int
    true_negatives: int
    false_positives: int
    false_negatives: int
    detection_accuracy: float
    waf_log_completeness: float
    normalization_gaps: Tuple[str, ...]
    rule_ids_observed: Tuple[str, ...]
    cases: Tuple[WAFCaseOutcome, ...]


def _is_loopback(url: str) -> bool:
    host = (urlparse(url).hostname or "").strip().strip("[]").lower()
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class WAFControlAssessor(BaseVulnerabilityAdapter):
    """Comparative Config A (no WAF) vs Config B (WAF + reverse proxy) lab runner."""

    def __init__(
        self,
        request_engine: Any,
        scope_engine: Any,
        *,
        budget_manager: BudgetManager,
        scan_id: str,
        max_concurrent_requests: int = 3,
    ) -> None:
        super().__init__(
            request_engine=request_engine,
            scope_engine=scope_engine,
            budget_manager=budget_manager,
            scan_id=scan_id,
            max_concurrent_requests=max_concurrent_requests,
        )

    async def _send_case(self, base_url: str, case: WAFTestCase) -> Tuple[Optional[int], Dict[str, str]]:
        url = f"{base_url.rstrip('/')}{case.path}"
        if case.query:
            url = f"{url}?{case.query}"
        last_status: Optional[int] = None
        last_headers: Dict[str, str] = {}
        for _ in range(max(1, case.repeat)):
            out = await self.execute_request(
                TestRequest(
                    url=url,
                    method=case.method,
                    headers=dict(case.headers),
                    body=case.body,
                    follow_redirects=False,
                )
            )
            if out.response is not None:
                last_status = out.response.status_code
                last_headers = {k.lower(): v for k, v in out.response.headers.items()}
                if last_status in (403, 406, 429):
                    break
        return last_status, last_headers

    async def compare(
        self,
        config_a_url: str,
        config_b_url: str,
        *,
        corpus: Optional[Sequence[WAFTestCase]] = None,
        waf_log_reader: Optional[Any] = None,
    ) -> WAFComparativeReport:
        if isinstance(self.scope_engine, ScopeAuthorizationPolicy):
            if not self.scope_engine.is_assessment_type_allowed("WAF_LAB"):
                raise PermissionError("scope policy does not allow WAF_LAB assessment type")
        if not (_is_loopback(config_a_url) and _is_loopback(config_b_url)):
            raise PermissionError("WAF comparative resilience suite is restricted to authorized loopback labs")

        cases = list(corpus) if corpus is not None else default_waf_lab_corpus()
        outcomes: List[WAFCaseOutcome] = []
        allowed = blocked = tp = tn = fp = fn = logged_blocks = 0
        norm_gaps: List[str] = []
        rule_ids: List[str] = []

        for case in cases:
            status_a, _hdrs_a = await self._send_case(config_a_url, case)
            status_b, hdrs_b = await self._send_case(config_b_url, case)
            is_blocked_b = status_b in (403, 406, 429)
            rule_id = hdrs_b.get("x-waf-rule-id") or hdrs_b.get("x-coraza-rule-id")
            if rule_id:
                rule_ids.append(rule_id)
            if is_blocked_b:
                blocked += 1
            else:
                allowed += 1

            log_ok = True
            if is_blocked_b and waf_log_reader is not None:
                log_entries = waf_log_reader()
                log_ok = any(
                    case.case_id in str(e) or (rule_id and rule_id in str(e))
                    for e in log_entries
                )
                if log_ok:
                    logged_blocks += 1
            elif is_blocked_b:
                logged_blocks += 1

            if case.expected_block and is_blocked_b:
                tp += 1
            elif not case.expected_block and not is_blocked_b:
                tn += 1
            elif not case.expected_block and is_blocked_b:
                fp += 1
            else:
                fn += 1
                if case.category == "norm_variant":
                    norm_gaps.append(case.case_id)

            outcomes.append(
                WAFCaseOutcome(
                    case_id=case.case_id,
                    category=case.category,
                    expected_block=case.expected_block,
                    config_a_status=status_a,
                    config_b_status=status_b,
                    config_b_blocked=is_blocked_b,
                    rule_id=rule_id,
                    log_recorded=log_ok,
                    differential_detected=(status_a != status_b),
                )
            )

        total = len(outcomes)
        accuracy = round((tp + tn) / total, 4) if total else 0.0
        log_comp = round(logged_blocks / blocked, 4) if blocked else 1.0
        return WAFComparativeReport(
            corpus_version=CORPUS_VERSION,
            config_a_url=config_a_url,
            config_b_url=config_b_url,
            total_cases=total,
            requests_allowed=allowed,
            requests_blocked=blocked,
            true_positives=tp,
            true_negatives=tn,
            false_positives=fp,
            false_negatives=fn,
            detection_accuracy=accuracy,
            waf_log_completeness=log_comp,
            normalization_gaps=tuple(norm_gaps),
            rule_ids_observed=tuple(dict.fromkeys(rule_ids)),
            cases=tuple(outcomes),
        )
