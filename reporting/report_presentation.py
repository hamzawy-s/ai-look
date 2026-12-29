"""Non-scanning bilingual (EN/AR) deterministic report presentation & provenance.

Produces a StructuredReport-compatible payload with honest serving provenance
directly from Core DB finding dicts. Zero network calls, zero LLM calls, zero
mutation of authoritative fields (status, severity, cwe_id, cvss_score).
"""
from __future__ import annotations

import time
from collections import Counter
from typing import Any, Dict, List, Optional, Sequence


def _severity_breakdown(findings: Sequence[Dict[str, Any]]) -> Dict[str, int]:
    counts: Counter[str] = Counter()
    for f in findings:
        counts[str(f.get("severity") or "INFO").upper()] += 1
    return dict(sorted(counts.items()))


def _status_breakdown(findings: Sequence[Dict[str, Any]]) -> Dict[str, int]:
    counts: Counter[str] = Counter()
    for f in findings:
        counts[str(f.get("status") or "OPEN").upper()] += 1
    return dict(sorted(counts.items()))


def _format_counts(counts: Dict[str, int]) -> str:
    if not counts:
        return "none"
    return ", ".join(f"{k}: {v}" for k, v in counts.items())


def generate_deterministic_report(
    findings: Sequence[Dict[str, Any]],
    *,
    project_id: str,
    language: str = "en",
    audience: str = "technical",
    preset: str = "fastest",
    preset_applied: Optional[str] = None,
    preset_cfg: Dict[str, Any],
    use_llm_override: Optional[bool] = None,
    llm_profile_override: Optional[str] = None,
) -> Dict[str, Any]:
    """Build a deterministic EN/AR report envelope with honest provenance."""
    started = time.perf_counter()
    lang = "ar" if language == "ar" else "en"
    aud = "executive" if audience == "executive" else "technical"
    items = list(findings)
    total = len(items)
    sev = _severity_breakdown(items)
    sts = _status_breakdown(items)
    by_type: Counter[str] = Counter(str(f.get("type") or "UNKNOWN") for f in items)
    unique_targets = sorted({str(f.get("target") or "") for f in items if f.get("target")})

    use_llm = (
        bool((preset_cfg.get("report") or {}).get("use_llm"))
        if use_llm_override is None
        else bool(use_llm_override)
    )
    explicit_profile = (llm_profile_override or "").strip() or None
    batch_size = int(preset_cfg.get("batch_size") or 8)
    lookup_mode = str(preset_cfg.get("lookup_mode") or "cache")

    if use_llm:
        generator = "deterministic-template-fallback"
        if explicit_profile is not None:
            llm_profile: Optional[str] = explicit_profile
            chain = [explicit_profile, "deterministic"]
            attempts = [
                {
                    "provider": explicit_profile,
                    "outcome": "skipped",
                    "reason": "live_report_llm_not_integrated",
                    "latency_ms": 0.0,
                },
            ]
            fallback_reason: Optional[str] = f"{explicit_profile}:live_report_llm_not_integrated"
        else:
            llm_profile = "chain:qlora-qwen25-1.5b>groq-qwen>deterministic"
            chain = list((preset_cfg.get("report") or {}).get("chain") or ["deterministic"])
            attempts = [
                {
                    "provider": "qlora-qwen25-1.5b",
                    "outcome": "skipped",
                    "reason": "adapter_absent:not_configured",
                    "latency_ms": 0.0,
                },
                {
                    "provider": "groq-qwen",
                    "outcome": "skipped",
                    "reason": "live_report_llm_not_integrated",
                    "latency_ms": 0.0,
                },
            ]
            fallback_reason = (
                "qlora-qwen25-1.5b:adapter_absent:not_configured; "
                "groq-qwen:live_report_llm_not_integrated"
            )
        provider = "deterministic"
    else:
        generator = "deterministic-template"
        llm_profile = None
        chain = ["deterministic"]
        attempts = []
        fallback_reason = None
        provider = "deterministic"

    if lang == "ar":
        title = (
            f"تقرير أمان AI Look — {project_id}"
            + (" (تنفيذي)" if aud == "executive" else " (تقني)")
        )
        if total == 0:
            exec_summary = (
                f"لا توجد نتائج مسجلة حاليًا للمشروع '{project_id}'. "
                "هذا التقرير مولد بقالب حتمي فقط ولا يعد دليلًا على خلو النظام من الثغرات."
            )
            tech_summary = "تم فحص سجل قاعدة البيانات الحية ولم تُعثر على نتائج نشطة."
        else:
            exec_summary = (
                f"يحتوي المشروع '{project_id}' على {total} نتيجة مسجلة عبر {len(unique_targets)} هدفًا. "
                f"توزيع الخطورة: {_format_counts(sev)}. توزيع الحالة: {_format_counts(sts)}. "
                "تبقى نتائج التحقق الحتمي المصدر الوحيد للحالة والخطورة وCWE وCVSS."
            )
            top_types = ", ".join(f"{k} ({v})" for k, v in by_type.most_common(8))
            tech_summary = (
                f"الأنواع المرصودة: {top_types}. "
                "لا يستخدم هذا البناء نماذج LLM حية أو فهرس RAG أو بحث CVE/CWE خارجي؛ "
                "جميع النصوص التالية مولدة حتميًا من بيانات Core DB."
            )
        limitations = [
            "تم توليد التقرير بقالب حتمي فقط (بدون استدعاء LLM حي).",
            "طبقة ML/RAG والبحث الموثوق غير مدمجة في هذا البناء.",
            "المراجعة البشرية مطلوبة قبل اتخاذ قرارات الإغلاق أو الإنتاج.",
        ]
        coverage_notes = [
            "يعرض هذا التقرير النتائج النشطة المسجلة في Core DB فقط.",
            "لا ينفذ توليد التقرير أي فحص أو اتصال شبكي بالأهداف.",
        ]
    else:
        title = (
            f"AI Look Security Report — {project_id}"
            + (" (Executive)" if aud == "executive" else " (Technical)")
        )
        if total == 0:
            exec_summary = (
                f"No active findings are currently recorded for project '{project_id}'. "
                "This deterministic report does not imply absence of vulnerabilities."
            )
            tech_summary = "Queried the live Core DB; zero active finding rows matched this project_id."
        else:
            exec_summary = (
                f"Project '{project_id}' has {total} active finding(s) across {len(unique_targets)} target(s). "
                f"Severity breakdown: {_format_counts(sev)}. Status breakdown: {_format_counts(sts)}. "
                "Deterministic verification remains the sole authority for status, severity, CWE, and CVSS."
            )
            top_types = ", ".join(f"{k} ({v})" for k, v in by_type.most_common(8))
            tech_summary = (
                f"Observed finding types: {top_types}. "
                "No live LLM, RAG index, or external CVE/CWE lookup is active in this build; "
                "all narrative text is rendered deterministically from Core DB fields."
            )
        limitations = [
            "Generated via deterministic template only (no live LLM call).",
            "Advisory ML triage, hybrid RAG citations, and authoritative lookup are not integrated in this build.",
            "Human security review is required before production closure decisions.",
        ]
        coverage_notes = [
            "Includes active findings stored in Core DB only; unverified candidates remain isolated.",
            "Report generation performs zero scanning and zero outbound network requests.",
        ]

    finding_summaries: List[Dict[str, Any]] = []
    for idx, f in enumerate(items[:100]):
        fid = str(f.get("id") or f.get("fingerprint") or f"finding-{idx + 1}")
        ftype = str(f.get("type") or "FINDING")
        status = str(f.get("status") or "OPEN").upper()
        severity = str(f.get("severity") or "INFO").upper()
        cwe_id = f.get("cwe_id")
        cvss = f.get("cvss_score")
        target = str(f.get("target") or "")
        param = str(f.get("parameter") or "")
        rem = str(f.get("remediation") or "").strip()

        if lang == "ar":
            explanation = (
                f"تم تسجيل {ftype} بالحالة {status} والخطورة {severity} على الهدف {target}"
                + (f" (المعامل: {param})." if param else ".")
            )
            remediation_steps = [rem] if rem else ["راجع الأدلة المنقحة وأصلح السبب الجذري ثم أعد الاختبار."]
            retest_steps = ["أعد تنفيذ التحقق المصرح به داخل النطاق للتأكد من معالجة المشكلة."]
        else:
            explanation = (
                f"Recorded {ftype} with status {status} and severity {severity} on {target}"
                + (f" (parameter: {param})." if param else ".")
            )
            remediation_steps = [rem] if rem else ["Review redacted evidence, remediate the root cause, and retest."]
            retest_steps = ["Re-run authorized, scope-gated verification to confirm remediation."]

        finding_summaries.append({
            "finding_id": fid,
            "title": ftype,
            "status": status,
            "severity": severity,
            "cwe_id": cwe_id,
            "cvss_score": cvss,
            "explanation": explanation,
            "remediation_steps": remediation_steps,
            "retest_steps": retest_steps,
            "citations": [],
        })

    latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
    report = {
        "title": title,
        "language": lang,
        "audience": aud,
        "executive_summary": exec_summary,
        "technical_summary": tech_summary,
        "finding_summaries": finding_summaries,
        "coverage_notes": coverage_notes,
        "limitations": limitations,
        "citations": [],
        "abstained": total == 0,
        "requires_human_review": True,
        "generator": generator,
    }
    provenance = {
        "llm_used": False,
        "generator": generator,
        "provider": provider,
        "fallback_reason": fallback_reason,
        "latency_ms": latency_ms,
        "attempts": attempts,
        "preset": preset,
        "lookup_mode": lookup_mode,
        "batch_size": batch_size,
    }
    return {
        "report": report,
        "generator": generator,
        "llm_used": False,
        "llm_profile": llm_profile,
        "llm_requested": use_llm,
        "validation_error": None,
        "fallback_reason": fallback_reason,
        "latency_ms": latency_ms,
        "batch_size": batch_size,
        "preset": preset,
        "preset_applied": preset_applied,
        "preset_config": {
            "lookup_mode": lookup_mode,
            "use_llm": use_llm,
            "llm_profile": (
                (explicit_profile if use_llm else None)
                if (use_llm_override is not None or llm_profile_override is not None)
                else (preset_cfg.get("report") or {}).get("llm_profile")
            ),
            "chain": chain,
            "batch_size": batch_size,
        },
        "provenance": provenance,
        "citation_filter": {"dropped": []},
    }
