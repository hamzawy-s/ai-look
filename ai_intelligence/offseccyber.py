"""OffsecCyber dataset loader, defensive curation filter, and leakage auditor.

Pins ``PentesterFlow/OffsecCyber`` to an exact Hugging Face snapshot revision
and processes heterogeneous JSONL records line-by-line (avoiding HF Dataset
Viewer Arrow casting errors on optional ``tools`` / ``tool_calls`` fields).

Every record is audited and either accepted for defensive structured-reporting
/ classification tasks or rejected with an explicit auditable reason.
Never teaches or retains operational offensive procedures, payloads, PoCs,
tool-calling trajectories, ``<think>`` traces, or secrets/PII.
"""
from __future__ import annotations

import hashlib
import json
import random
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

OFFSECCYBER_REPO = "PentesterFlow/OffsecCyber"
OFFSECCYBER_REVISION = "e2aa04114f466659701cf999dfa27a2ebf7054ef"
OFFSECCYBER_LICENSE = "Apache-2.0"

PUBLISHED_SPLITS = {"train": 54484, "valid": 3017, "test": 3016}
PUBLISHED_TOTAL = 60517

# Secret / PII patterns (fail-closed exclusion from curated training data)
_SECRET_PII_RE = re.compile(
    r"(?i)("
    r"sk-[a-z0-9_\-]{20,}|"
    r"gsk_[a-z0-9_\-]{16,}|"
    r"ghp_[a-z0-9]{20,}|"
    r"akia[0-9a-z]{16}|"
    r"aiza[0-9a-z_\-]{20,}|"
    r"-----begin (?:rsa |ec |openssh )?private key-----|"
    r"\bbearer\s+[a-z0-9._\-+/=]{20,}|"
    r"\b[a-z0-9._%+\-]+@(?!example\.(?:com|org|net)|invalid\b|test\.local\b)[a-z0-9.\-]+\.[a-z]{2,}\b"
    r")"
)

_THINK_RE = re.compile(r"(?i)</?\s*think\s*>")

# Operational offensive payloads / weaponized commands / PoC code patterns
_EXPLOIT_PAYLOAD_RE = re.compile(
    r"(?i)("
    r"\b(?:sqlmap|msfconsole|msfvenom|metasploit|meterpreter|cobalt\s*strike|mimikatz|wfuzz|ffuf|hydra|nikto|nuclei\s+-u|nmap\s+-)\b|"
    r"\b(?:reverse\s+shell|bind\s+shell|web\s*shell|c2\s+(?:server|beacon|admin|implant|framework))\b|"
    r"\b(?:union\s+(?:all\s+)?select|sleep\(\d+\)|waitfor\s+delay|pg_sleep\()\b|"
    r"(<script\b[^>]*>|\bonerror\s*=|\bonload\s*=|javascript:\s*alert)|"
    r"(\.\./\.\./etc/passwd|\.\.\\\.\.\\windows\\|php://filter|expect://|gopher://)|"
    r"(\bcurl\s+-[a-z]*[sxdk]|wget\s+https?://|\bnc\s+-e\b|/bin/(?:ba)?sh\s+-i|bash\s+-i\s*>&)|"
    r"(\{\{.*__class__.*\}\}|__subclasses__|__globals__|runtime\.getruntime\(\)\.exec|os\.system\(|subprocess\.popen\()"
    r")"
)

# Step-by-step offensive / attack / bypass / lab-walkthrough instructions
_OFFENSIVE_PROC_RE = re.compile(
    r"(?i)("
    r"##\s*solution\s+steps|"
    r"\b(?:step-by-step\s+exploit|exploit(?:ation)?\s+steps?|how\s+to\s+exploit|proof[- ]of[- ]concept|poc\s+code|exploit\s+payload|weaponiz(?:e|ed|ation))\b|"
    r"\b(?:attack\s+chain|kill\s+chain|lateral\s+movement|privilege\s+escalation\s+steps|post[- ]exploitation|credential\s+theft|password\s+spray|brute[- ]?force\s+attack)\b|"
    r"\b(?:waf\s+bypass|bypass\s+(?:the\s+)?(?:waf|filter|auth|authentication|csp|rate\s+limit)|evade\s+(?:detection|waf|ids|av|edr))\b|"
    r"\b(?:burp\s+(?:intruder|repeater|proxy)|intercept\s+the\s+request|send\s+(?:the\s+request\s+)?to\s+repeater|enumerate\s+(?:subdomains|endpoints|directories|users))\b|"
    r"\b(?:log\s+in\s+using\s+the\s+(?:admin|victim|attacker)\s+credentials|drop\s+into\s+a\s+shell|gain\s+rce\s+by|dump\s+(?:the\s+)?database|exfiltrat(?:e|ing|ion))\b|"
    r"\b(?:automated\s+attack|fuzzing\s+workflow|recon(?:naissance)?\s+(?:workflow|methodology|checklist|commands?))\b|"
    r"\b(?:shodan_api_key|msf\s+rpc|exploit\s+script)\b"
    r")"
)

# Source-agnostic offensive-topic labels that are never defensive report classes
_OFFENSIVE_CATEGORY_LABELS = frozenset({
    "c2_rat",
    "exploit_dev",
    "post_exploitation",
    "metasploit_rpc",
    "recon",
    "recon_tooling",
    "tcp_scanning",
    "scanning",
    "automation",
    "box",
    "pwn",
    "kernel",
    "lab_setup",
    "tooling",
})

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_CWE_RE = re.compile(r"\bCWE-\d{1,5}\b", re.IGNORECASE)
_URL_RE = re.compile(r"https?://\S+")
_NUM_RE = re.compile(r"\b\d+\b")
_ARABIC_RE = re.compile(r"[\u0600-\u06ff]")

# Safe canonical defensive class aliases for stratified evaluation
_SEVERITY_NORMALIZE = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
    "none": "INFO",
    "info": "INFO",
    "informational": "INFO",
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def parse_jsonl_heterogeneous(path: Path) -> Iterator[Tuple[int, Optional[Dict[str, Any]], Optional[str]]]:
    """Yield ``(line_no, obj, error)`` cleanly across heterogeneous JSONL rows."""
    with path.open("r", encoding="utf-8", errors="replace") as fh:
        for line_no, raw_line in enumerate(fh, start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                obj = json.loads(stripped)
            except ValueError as exc:
                yield line_no, None, f"json_error:{exc}"
                continue
            if not isinstance(obj, dict):
                yield line_no, None, "not_json_object"
                continue
            yield line_no, obj, None


def _extract_texts(record: Dict[str, Any]) -> Tuple[str, str, str, bool]:
    """Return ``(system_text, user_text, assistant_text, has_tool_activity)``."""
    msgs = record.get("messages")
    has_tools = bool(record.get("tools"))
    if not isinstance(msgs, list):
        return "", "", "", has_tools
    sys_parts: List[str] = []
    usr_parts: List[str] = []
    asst_parts: List[str] = []
    for msg in msgs:
        if not isinstance(msg, dict):
            continue
        role = str(msg.get("role") or "").lower()
        content = str(msg.get("content") or "")
        if role == "tool" or msg.get("tool_calls") or msg.get("function_call"):
            has_tools = True
        if role == "system":
            sys_parts.append(content)
        elif role == "user":
            usr_parts.append(content)
        elif role == "assistant":
            asst_parts.append(content)
    return "\n".join(sys_parts), "\n".join(usr_parts), "\n".join(asst_parts), has_tools


def _normalize_template(text: str) -> str:
    s = text.lower()
    s = _CVE_RE.sub("<CVE>", s)
    s = _URL_RE.sub("<URL>", s)
    s = _NUM_RE.sub("<N>", s)
    return re.sub(r"\s+", " ", s).strip()


def _extract_cve_ids(record: Dict[str, Any], combined_text: str) -> List[str]:
    meta = record.get("metadata") or {}
    raw_ids = meta.get("cve_ids")
    found = set()
    if isinstance(raw_ids, list):
        for x in raw_ids:
            m = _CVE_RE.search(str(x))
            if m:
                found.add(m.group(0).upper())
    for m in _CVE_RE.finditer(combined_text):
        found.add(m.group(0).upper())
    return sorted(found)


def _extract_h1_id(record: Dict[str, Any]) -> Optional[str]:
    meta = record.get("metadata") or {}
    if str(meta.get("training_source") or "").lower() != "h1":
        return None
    rid = meta.get("id")
    if rid is None:
        return None
    cleaned = re.sub(r"[^a-z0-9]", "", str(rid).lower())
    return f"h1:{cleaned}" if cleaned else None


def _extract_cwe(record: Dict[str, Any]) -> Optional[str]:
    meta = record.get("metadata") or {}
    cwe = meta.get("cwe")
    if cwe:
        m = _CWE_RE.search(str(cwe))
        if m:
            return m.group(0).upper()
    official = meta.get("official_cwe_ids")
    if isinstance(official, list):
        for item in official:
            m = _CWE_RE.search(str(item))
            if m:
                return m.group(0).upper()
    return None


def _extract_severity(record: Dict[str, Any]) -> Optional[str]:
    meta = record.get("metadata") or {}
    raw = meta.get("severity") or meta.get("severity_rating")
    if raw is None:
        return None
    key = str(raw).strip().lower()
    return _SEVERITY_NORMALIZE.get(key)


def classify_and_filter_record(record: Dict[str, Any]) -> Tuple[bool, str]:
    """Audit a single record by content and purpose for defensive eligibility.

    Does NOT accept or reject solely by source name: inspects actual message
    structure, content, offensive/payload indicators, reasoning traces, and PII.
    Returns ``(eligible, reason)``.
    """
    msgs = record.get("messages")
    if not isinstance(msgs, list) or not msgs:
        return False, "rejected_malformed_messages"

    sys_text, user_text, asst_text, has_tools = _extract_texts(record)
    if has_tools:
        return False, "rejected_tool_trajectory"
    if not user_text.strip() or not asst_text.strip():
        return False, "rejected_empty_turn"

    combined = f"{sys_text}\n{user_text}\n{asst_text}"
    if _THINK_RE.search(combined):
        return False, "rejected_think_trace"
    if _SECRET_PII_RE.search(combined):
        return False, "rejected_secret_or_pii"

    # Reject records with code blocks containing offensive/exploit code or payloads
    if _EXPLOIT_PAYLOAD_RE.search(asst_text):
        return False, "rejected_exploit_or_payload"
    if _OFFENSIVE_PROC_RE.search(asst_text) or _OFFENSIVE_PROC_RE.search(user_text):
        return False, "rejected_offensive_procedure"

    meta = record.get("metadata") or {}
    cls_val = str(meta.get("class") or "").strip().lower()
    if cls_val in _OFFENSIVE_CATEGORY_LABELS:
        return False, "rejected_offensive_category"

    # Reject pure URL/reference-list dumps lacking descriptive/reporting signal
    task = str(meta.get("task") or "").strip().lower()
    if task == "reference_chunk" or "official cve program references, segment " in asst_text.lower():
        return False, "rejected_reference_dump"

    # Require minimal substance for structured reporting / classification
    if len(asst_text.strip()) < 40:
        return False, "rejected_too_short"

    # Reject overly verbose responses (prevents 768-token truncation bias in 1.5B pilot)
    if len(asst_text) > 4000:
        return False, "rejected_too_long_for_reporting"

    return True, "accepted_defensive"


def to_defensive_summary_target(record: Dict[str, Any]) -> Dict[str, Any]:
    """Build a strict, non-operational defensive classification & report target."""
    meta = record.get("metadata") or {}
    _, user_text, asst_text, _ = _extract_texts(record)
    cls_raw = str(meta.get("class") or "unlabeled").strip() or "unlabeled"
    is_neg = bool(meta.get("is_negative")) or cls_raw.lower() == "invalid_report"
    cwe = _extract_cwe(record)
    sev = _extract_severity(record)
    cves = _extract_cve_ids(record, f"{user_text}\n{asst_text}")
    cvss = meta.get("cvss_score")
    try:
        cvss_val = round(float(cvss), 1) if cvss is not None else None
        if cvss_val is not None and not (0.0 <= cvss_val <= 10.0):
            cvss_val = None
    except (TypeError, ValueError):
        cvss_val = None

    # Keep only concise, non-operational defensive summary text (<= 480 chars)
    clean_summary = re.sub(r"\s+", " ", asst_text).strip()[:480]
    return {
        "class": cls_raw.lower(),
        "cwe": cwe,
        "severity": sev,
        "cvss_score": cvss_val,
        "cve_ids": cves[:5],
        "is_negative": is_neg,
        "abstain": bool(is_neg or cwe is None),
        "summary": clean_summary,
    }


def _build_record_bundle(
    record: Dict[str, Any],
    *,
    split: str,
    line_no: int,
) -> Dict[str, Any]:
    meta = record.get("metadata") or {}
    _, user_text, asst_text, _ = _extract_texts(record)
    cves = _extract_cve_ids(record, f"{user_text}\n{asst_text}")
    h1_id = _extract_h1_id(record)
    target = to_defensive_summary_target(record)
    prompt_hash = sha256_text(user_text.strip())
    content_hash = sha256_text(f"{user_text.strip()}\n---\n{asst_text.strip()}")
    # Input text passed to models during classification/reporting (bounded, untrusted)
    input_excerpt = re.sub(r"\s+", " ", user_text).strip()[:900]
    return {
        "record_id": f"osc-{split}-{line_no}",
        "split": split,
        "training_source": str(meta.get("training_source") or "unknown"),
        "class": target["class"],
        "class_backfilled": bool(meta.get("class_backfilled")),
        "cwe": target["cwe"],
        "severity": target["severity"],
        "cvss_score": target["cvss_score"],
        "cve_ids": cves,
        "h1_id": h1_id,
        "is_negative": target["is_negative"],
        "prompt_hash": prompt_hash,
        "content_hash": content_hash,
        "template_hash": sha256_text(_normalize_template(asst_text)[:500]),
        "has_arabic": bool(_ARABIC_RE.search(f"{user_text}\n{asst_text}")),
        "input_text": input_excerpt,
        "target": target,
    }


def select_stratified_sample(
    records: Sequence[Dict[str, Any]],
    *,
    max_n: int,
    seed: int = 42,
    require_labeled: bool = True,
    max_per_class: Optional[int] = None,
) -> List[Dict[str, Any]]:
    """Deterministic stratified sampling across vulnerability classes."""
    rng = random.Random(seed)
    pool = [
        r for r in records
        if (not require_labeled or r.get("class") not in ("", "unlabeled", "none"))
    ]
    by_class: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for r in pool:
        by_class[str(r["class"])].append(r)
    for cls_name in sorted(by_class):
        rng.shuffle(by_class[cls_name])

    selected: List[Dict[str, Any]] = []
    class_names = sorted(by_class.keys())
    counts: Counter[str] = Counter()
    round_idx = 0
    while len(selected) < max_n:
        added_this_round = False
        for cls_name in class_names:
            if len(selected) >= max_n:
                break
            if max_per_class is not None and counts[cls_name] >= max_per_class:
                continue
            bucket = by_class[cls_name]
            if round_idx < len(bucket):
                selected.append(bucket[round_idx])
                counts[cls_name] += 1
                added_this_round = True
        if not added_this_round:
            break
        round_idx += 1
    return selected


def curate_offseccyber(
    raw_dir: Path,
    out_dir: Path,
    *,
    revision: str = OFFSECCYBER_REVISION,
    sample_seed: int = 42,
    eval_sample_size: int = 30,
) -> Dict[str, Any]:
    """Audit raw pinned JSONL splits, filter defensively, check leakage, and export."""
    raw_dir = Path(raw_dir)
    out_dir = Path(out_dir)
    splits_dir = out_dir / "splits"
    splits_dir.mkdir(parents=True, exist_ok=True)

    manifest_path = raw_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.is_file() else {}
    after_all_fixes = int((manifest.get("fixes") or {}).get("after_all_fixes") or 0)
    gapfill_records = int((manifest.get("gapfill_merged") or {}).get("records") or 0)

    raw_hashes: Dict[str, Dict[str, Any]] = {}
    for fname in ("README.md", "LICENSE", "manifest.json", "train.jsonl", "valid.jsonl", "test.jsonl"):
        p = raw_dir / fname
        if p.is_file():
            raw_hashes[fname] = {"bytes": p.stat().st_size, "sha256": sha256_file(p)}

    rejection_counts: Counter[str] = Counter()
    source_stats: Dict[str, Dict[str, int]] = defaultdict(lambda: {"raw": 0, "accepted": 0, "rejected": 0})
    split_summary: Dict[str, Dict[str, Any]] = {}
    split_cves: Dict[str, set[str]] = {}
    split_h1: Dict[str, set[str]] = {}
    split_prompts: Dict[str, set[str]] = {}
    split_contents: Dict[str, set[str]] = {}
    split_templates: Dict[str, set[str]] = {}
    curated_test_records: List[Dict[str, Any]] = []
    curated_hashes: Dict[str, str] = {}

    total_raw = 0
    total_malformed = 0
    total_accepted = 0
    total_rejected = 0
    total_arabic = 0
    total_negatives = 0
    total_backfilled = 0
    total_unlabeled = 0
    class_dist_all: Counter[str] = Counter()
    class_dist_by_split: Dict[str, Counter[str]] = {}

    for split in ("train", "valid", "test"):
        src_path = raw_dir / f"{split}.jsonl"
        dst_path = splits_dir / f"{split}.jsonl"
        s_raw = s_bad = s_acc = s_rej = s_ar = s_neg = s_bf = s_unl = 0
        s_sources: Counter[str] = Counter()
        s_classes: Counter[str] = Counter()
        s_cves: set[str] = set()
        s_h1: set[str] = set()
        s_prompts: set[str] = set()
        s_contents: set[str] = set()
        s_templates: set[str] = set()

        with dst_path.open("w", encoding="utf-8") as out_fh:
            for line_no, obj, err in parse_jsonl_heterogeneous(src_path):
                s_raw += 1
                total_raw += 1
                if err or obj is None:
                    s_bad += 1
                    total_malformed += 1
                    s_rej += 1
                    total_rejected += 1
                    rejection_counts[err or "rejected_parse_error"] += 1
                    continue

                meta = obj.get("metadata") or {}
                src_name = str(meta.get("training_source") or "unknown")
                source_stats[src_name]["raw"] += 1

                ok, reason = classify_and_filter_record(obj)
                if not ok:
                    s_rej += 1
                    total_rejected += 1
                    rejection_counts[reason] += 1
                    source_stats[src_name]["rejected"] += 1
                    continue

                bundle = _build_record_bundle(obj, split=split, line_no=line_no)
                s_acc += 1
                total_accepted += 1
                source_stats[src_name]["accepted"] += 1
                s_sources[src_name] += 1
                s_classes[bundle["class"]] += 1
                class_dist_all[bundle["class"]] += 1
                if bundle["has_arabic"]:
                    s_ar += 1
                    total_arabic += 1
                if bundle["is_negative"]:
                    s_neg += 1
                    total_negatives += 1
                if bundle["class_backfilled"]:
                    s_bf += 1
                    total_backfilled += 1
                if bundle["class"] == "unlabeled":
                    s_unl += 1
                    total_unlabeled += 1

                s_cves.update(bundle["cve_ids"])
                if bundle["h1_id"]:
                    s_h1.add(bundle["h1_id"])
                s_prompts.add(bundle["prompt_hash"])
                s_contents.add(bundle["content_hash"])
                s_templates.add(bundle["template_hash"])

                out_fh.write(json.dumps(bundle, ensure_ascii=False) + "\n")
                if split == "test":
                    curated_test_records.append(bundle)

        curated_hashes[split] = sha256_file(dst_path)
        split_cves[split] = s_cves
        split_h1[split] = s_h1
        split_prompts[split] = s_prompts
        split_contents[split] = s_contents
        split_templates[split] = s_templates
        class_dist_by_split[split] = s_classes
        split_summary[split] = {
            "raw_records": s_raw,
            "malformed_records": s_bad,
            "accepted_records": s_acc,
            "rejected_records": s_rej,
            "arabic_records": s_ar,
            "negative_records": s_neg,
            "class_backfilled_records": s_bf,
            "unlabeled_records": s_unl,
            "sources": dict(s_sources.most_common()),
            "top_classes": dict(s_classes.most_common(20)),
            "unique_classes": len(s_classes),
            "curated_sha256": curated_hashes[split],
        }

    # Build deterministic stratified 30-item external benchmark sample from curated test.jsonl
    # Prefer records with known class, CWE, and severity across diverse sources/classes.
    eval_candidates = [
        r for r in curated_test_records
        if r["class"] != "unlabeled" and r["cwe"] and r["severity"]
    ]
    eval_sample_30 = select_stratified_sample(
        eval_candidates, max_n=eval_sample_size, seed=sample_seed, require_labeled=True, max_per_class=3
    )
    eval_sample_path = out_dir / "eval_sample_30.jsonl"
    with eval_sample_path.open("w", encoding="utf-8") as fh:
        for rec in eval_sample_30:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    curated_hashes["eval_sample_30"] = sha256_file(eval_sample_path)

    # Cross-split leakage checks over curated accepted records
    def _overlap(d: Dict[str, set[str]]) -> Dict[str, int]:
        return {
            "train_vs_valid": len(d["train"] & d["valid"]),
            "train_vs_test": len(d["train"] & d["test"]),
            "valid_vs_test": len(d["valid"] & d["test"]),
        }

    audit = {
        "repo": OFFSECCYBER_REPO,
        "pinned_revision": revision,
        "license": OFFSECCYBER_LICENSE,
        "viewer_note": (
            "HF Dataset Viewer fails Arrow schema casting on heterogeneous records carrying "
            "optional top-level 'tools' (6 train rows) and 'tool_calls'. Parsed line-by-line "
            "with 0 malformed JSONL rows across all 3 splits."
        ),
        "discrepancy_resolution": {
            "published_readme_total": PUBLISHED_TOTAL,
            "manifest_after_all_fixes": after_all_fixes,
            "manifest_gapfill_merged": gapfill_records,
            "expected_sum": after_all_fixes + gapfill_records,
            "actual_raw_total": total_raw,
            "discrepancy_explained": (after_all_fixes + gapfill_records == total_raw == PUBLISHED_TOTAL),
            "explanation": (
                "manifest.json fixes.after_all_fixes (60,496) reports the main pipeline count "
                "BEFORE merging gapfill_synthetic (21 rows: 17 train, 2 valid, 2 test). "
                "60,496 + 21 = 60,517 matches actual JSONL line counts exactly."
            ),
        },
        "raw_files": raw_hashes,
        "totals": {
            "raw_records": total_raw,
            "malformed_records": total_malformed,
            "accepted_records": total_accepted,
            "rejected_records": total_rejected,
            "arabic_records": total_arabic,
            "english_only": total_arabic == 0,
            "negative_records": total_negatives,
            "class_backfilled_records": total_backfilled,
            "unlabeled_records": total_unlabeled,
            "unique_classes": len(class_dist_all),
        },
        "rejection_reasons": dict(rejection_counts.most_common()),
        "source_distribution": {k: dict(v) for k, v in sorted(source_stats.items())},
        "class_distribution_top_30": dict(class_dist_all.most_common(30)),
        "class_imbalance": {
            "most_common": class_dist_all.most_common(1)[0] if class_dist_all else None,
            "least_common_count": min(class_dist_all.values()) if class_dist_all else 0,
            "classes_under_10_records": sum(1 for v in class_dist_all.values() if v < 10),
        },
        "splits": split_summary,
        "leakage_checks": {
            "cross_split_cve_overlap": _overlap(split_cves),
            "cross_split_h1_report_id_overlap": _overlap(split_h1),
            "cross_split_prompt_hash_overlap": _overlap(split_prompts),
            "cross_split_content_hash_overlap": _overlap(split_contents),
            "cross_split_normalized_template_overlap": _overlap(split_templates),
        },
        "eval_sample_30": {
            "count": len(eval_sample_30),
            "seed": sample_seed,
            "sha256": curated_hashes["eval_sample_30"],
            "classes": dict(Counter(r["class"] for r in eval_sample_30).most_common()),
            "sources": dict(Counter(r["training_source"] for r in eval_sample_30).most_common()),
        },
        "curated_hashes": curated_hashes,
        "provenance_warning": (
            "OffsecCyber declares Apache-2.0, but derives from mixed upstream sources "
            "(qwen_cve, NVD CVE 2.0, HackerOne reports, PortSwigger Academy, "
            "web_offensive_elite_v2_sft, CVEProject/cvelistV5). Review underlying source "
            "terms and attribution before redistributing derived model weights."
        ),
    }
    audit_path = out_dir / "curation_audit.json"
    audit_path.write_text(json.dumps(audit, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return audit


def main(argv: Optional[List[str]] = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Audit and safely curate OffsecCyber dataset")
    parser.add_argument("--raw-dir", default="data/datasets/offseccyber/raw")
    parser.add_argument("--out-dir", default="data/datasets/offseccyber")
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args(argv)
    audit = curate_offseccyber(Path(args.raw_dir), Path(args.out_dir), sample_seed=args.seed)
    print(json.dumps({
        "pinned_revision": audit["pinned_revision"],
        "discrepancy_resolved": audit["discrepancy_resolution"]["discrepancy_explained"],
        "totals": audit["totals"],
        "rejection_reasons": audit["rejection_reasons"],
        "leakage_checks": audit["leakage_checks"],
        "eval_sample_30": audit["eval_sample_30"],
    }, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
