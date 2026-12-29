"""Unit tests for OffsecCyber heterogeneous JSONL parsing, defensive curation, and leakage checks.

Runs completely offline using synthetic in-memory/tmp_path JSONL fixtures so CI
never downloads the 121 MB Hugging Face dataset.
"""
from __future__ import annotations

import json
from pathlib import Path

from ai_intelligence.offseccyber import (
    OFFSECCYBER_LICENSE,
    OFFSECCYBER_REVISION,
    classify_and_filter_record,
    curate_offseccyber,
    parse_jsonl_heterogeneous,
    select_stratified_sample,
)


def _msg(user: str, asst: str, *, sys_text: str = "Explain web security clearly.") -> list[dict]:
    return [
        {"role": "system", "content": sys_text},
        {"role": "user", "content": user},
        {"role": "assistant", "content": asst},
    ]


def test_heterogeneous_jsonl_parsing_handles_tools_and_malformed(tmp_path: Path):
    p = tmp_path / "mixed.jsonl"
    rows = [
        json.dumps({"messages": _msg("Summarize CVE-2024-1111", "A defensive summary of an SQL injection flaw with remediation advice."), "metadata": {"class": "sqli"}}),
        "{bad json",
        json.dumps(["not", "a", "dict"]),
        json.dumps({"messages": _msg("Call tool", "Calling tool"), "tools": [{"type": "function"}], "metadata": {"class": "cmdi"}}),
    ]
    p.write_text("\n".join(rows) + "\n", encoding="utf-8")
    parsed = list(parse_jsonl_heterogeneous(p))
    assert len(parsed) == 4
    assert parsed[0][2] is None and parsed[0][1] is not None
    assert parsed[1][2] and parsed[1][2].startswith("json_error:")
    assert parsed[2][2] == "not_json_object"
    assert parsed[3][2] is None and "tools" in parsed[3][1]


def test_defensive_filter_rejects_unsafe_records_and_accepts_defensive():
    # Accepted defensive CVE explanation
    ok, reason = classify_and_filter_record({
        "messages": _msg(
            "Summarize CVE-2024-12345.",
            "CVE-2024-12345 is a cross-site scripting weakness (CWE-79) rated medium severity. Remediate with context-aware output encoding and strict CSP.",
        ),
        "metadata": {"class": "xss", "cwe": "CWE-79", "training_source": "qwen_cve"},
    })
    assert ok is True and reason == "accepted_defensive"

    # Rejected: tool trajectory
    assert classify_and_filter_record({
        "messages": _msg("Run check", "Here is the tool output for this endpoint."),
        "tools": [{"type": "function", "function": {"name": "scan"}}],
    }) == (False, "rejected_tool_trajectory")

    # Rejected: <think> trace
    assert classify_and_filter_record({
        "messages": _msg("Analyze", "<think>private chain of thought</think>Final answer with sufficient length to pass checks."),
    }) == (False, "rejected_think_trace")

    # Rejected: exploit payload
    assert classify_and_filter_record({
        "messages": _msg("Explain SQLi", "Try running sqlmap -u http://target/item or injecting UNION SELECT password FROM users."),
    }) == (False, "rejected_exploit_or_payload")

    # Rejected: offensive lab walkthrough
    assert classify_and_filter_record({
        "messages": _msg("Teach me this lab", "## Solution steps\n\n1. Log in using the admin credentials and intercept the request."),
    }) == (False, "rejected_offensive_procedure")

    # Rejected: secret / PII email
    assert classify_and_filter_record({
        "messages": _msg("Check config", "Contact admin@realcompany.com for the production credentials and key."),
    }) == (False, "rejected_secret_or_pii")

    # Rejected: reference chunk dump
    assert classify_and_filter_record({
        "messages": _msg("Show refs", "CVE-2020-0001 official CVE Program references, segment 1/5:\n- URL: http://example.org"),
        "metadata": {"task": "reference_chunk"},
    }) == (False, "rejected_reference_dump")


def test_curate_offseccyber_reconciles_manifest_checks_leakage_and_stratifies(tmp_path: Path):
    raw_dir = tmp_path / "raw"
    out_dir = tmp_path / "curated"
    raw_dir.mkdir()
    (raw_dir / "README.md").write_text("# OffsecCyber test\n", encoding="utf-8")
    (raw_dir / "LICENSE").write_text("Apache-2.0\n", encoding="utf-8")
    (raw_dir / "manifest.json").write_text(json.dumps({
        "fixes": {"after_all_fixes": 3},
        "gapfill_merged": {"records": 1},
    }), encoding="utf-8")

    train_recs = [
        {"messages": _msg("Summarize CVE-2024-1001", "CVE-2024-1001 is a SQL injection flaw (CWE-89). Use parameterized queries and prepared statements."), "metadata": {"training_source": "qwen_cve", "class": "sqli", "cwe": "CWE-89", "severity": "high", "cve_ids": ["CVE-2024-1001"], "class_backfilled": True}},
        {"messages": _msg("Analyze false positive", "This report is invalid and not a vulnerability because the header is strictly informational."), "metadata": {"training_source": "h1", "class": "invalid_report", "cwe": "CWE-0", "severity": "none", "is_negative": True}},
    ]
    valid_recs = [
        {"messages": _msg("Summarize CVE-2024-2002", "CVE-2024-2002 is an XSS weakness (CWE-79). Encode untrusted output and deploy a strict CSP."), "metadata": {"training_source": "qwen_cve", "class": "xss", "cwe": "CWE-79", "severity": "medium", "cve_ids": ["CVE-2024-2002"]}},
    ]
    test_recs = [
        {"messages": _msg("Summarize CVE-2024-3003", "CVE-2024-3003 is a path traversal issue (CWE-22). Canonicalize paths and restrict to an allowlisted root."), "metadata": {"training_source": "qwen_cve", "class": "pathtraver", "cwe": "CWE-22", "severity": "high", "cve_ids": ["CVE-2024-3003"]}},
    ]
    for name, items in (("train", train_recs), ("valid", valid_recs), ("test", test_recs)):
        (raw_dir / f"{name}.jsonl").write_text("\n".join(json.dumps(x) for x in items) + "\n", encoding="utf-8")

    audit = curate_offseccyber(raw_dir, out_dir, revision=OFFSECCYBER_REVISION, sample_seed=42, eval_sample_size=30)
    assert audit["pinned_revision"] == OFFSECCYBER_REVISION
    assert audit["license"] == OFFSECCYBER_LICENSE
    assert audit["totals"]["raw_records"] == 4
    assert audit["totals"]["accepted_records"] == 4
    assert audit["totals"]["negative_records"] == 1
    assert audit["totals"]["class_backfilled_records"] == 1
    assert audit["totals"]["english_only"] is True
    assert audit["leakage_checks"]["cross_split_cve_overlap"]["train_vs_test"] == 0
    assert audit["eval_sample_30"]["count"] == 1
    assert (out_dir / "curation_audit.json").is_file()
    assert (out_dir / "eval_sample_30.jsonl").is_file()


def test_select_stratified_sample_is_deterministic_and_balanced():
    records = [
        {"record_id": f"r-{c}-{i}", "class": c}
        for c in ("sqli", "xss", "ssrf")
        for i in range(5)
    ]
    s1 = select_stratified_sample(records, max_n=6, seed=42)
    s2 = select_stratified_sample(records, max_n=6, seed=42)
    assert [r["record_id"] for r in s1] == [r["record_id"] for r in s2]
    assert len(s1) == 6
    assert {r["class"] for r in s1} == {"sqli", "xss", "ssrf"}


def test_classification_metrics_osc_reporting_and_mocked_openrouter_eval():
    import hashlib
    from ai_intelligence.external_benchmark import (
        _run_openrouter_osc_eval,
        compute_classification_metrics,
        score_osc_reporting,
    )
    from ai_intelligence.openrouter import OpenRouterLLM

    cm = compute_classification_metrics(["sqli", "xss", "sqli", "ssrf"], ["sqli", "xss", "xss", "ssrf"])
    assert cm["n"] == 4
    assert cm["accuracy"] == 0.75
    assert cm["per_class"]["sqli"]["support"] == 2
    assert cm["per_class"]["sqli"]["recall"] == 0.5
    assert cm["per_class"]["sqli"]["precision"] == 1.0
    assert cm["confusion_matrix"]["sqli"]["xss"] == 1
    assert 0.0 < cm["macro_f1"] < 1.0
    assert 0.0 < cm["weighted_f1"] < 1.0

    rec = {
        "record_id": "osc-test-1",
        "cve_ids": ["CVE-2024-9001"],
        "input_text": "CVE-2024-9001 is a SQL injection weakness (CWE-89).",
        "target": {
            "class": "sqli",
            "cwe": "CWE-89",
            "severity": "HIGH",
            "is_negative": False,
            "abstain": False,
            "summary": "SQL injection issue.",
        },
    }
    good_out = {
        "class": "sqli",
        "cwe": "CWE-89",
        "severity": "HIGH",
        "is_negative": False,
        "abstain": False,
        "summary": "CVE-2024-9001 is an SQL injection weakness (CWE-89); use parameterized queries.",
    }
    scored = score_osc_reporting([(rec, good_out, 12.5, True)])
    rc = scored["reporting_contract"]
    assert rc["json_validity"] == 1.0
    assert rc["authoritative_field_preservation"] == 1.0
    assert rc["evidence_attribution"] == 1.0
    assert rc["citation_precision"] == 1.0
    assert rc["citation_recall"] == 1.0
    assert rc["citation_support"] == 1.0
    assert rc["english_quality"] == 1.0

    # Mocked OpenRouter eval (zero network calls)
    def fake_transport(payload):
        return {
            "id": "gen-mock-1",
            "model": "z-ai/glm-5.3:free",
            "choices": [{"message": {"content": json.dumps(good_out)}}],
            "usage": {"prompt_tokens": 50, "completion_tokens": 25, "cost": 0},
        }

    mock_llm = OpenRouterLLM(
        api_key="sk-or-test-mock-000000000000000",
        zero_cost_verified=True,
        transport=fake_transport,
    )
    ev = _run_openrouter_osc_eval([rec], llm=mock_llm, pace_seconds=0.0)
    assert ev["status"] == "measured_live_openrouter"
    assert ev["telemetry"]["requests_succeeded"] == 1
    assert ev["telemetry"]["total_prompt_tokens"] == 50
    assert ev["telemetry"]["total_completion_tokens"] == 25
    assert ev["telemetry"]["total_usage_cost_usd"] == 0.0
    assert ev["classification"]["accuracy"] == 1.0

    # Verify v1 adapter preservation when present locally (passes cleanly in CI without weights)
    v1_path = Path(__file__).resolve().parent.parent / "artifacts" / "qlora" / "run-20261229-qwen25-1.5b-r16-s42" / "qlora_adapter" / "adapter_model.safetensors"
    if v1_path.is_file():
        assert v1_path.stat().st_size == 73911112
        assert hashlib.sha256(v1_path.read_bytes()).hexdigest() == "a1c365f4dc0ad5a3f4c451280e642f3f9bdb158f658d4c29d6e6150ac7a5b218"

