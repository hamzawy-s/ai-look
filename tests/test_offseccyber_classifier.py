"""Unit tests for OffsecCyber classifier label governance, leakage prevention, and metrics."""
from __future__ import annotations

import json
from pathlib import Path

from ai_intelligence.offseccyber_classifier import (
    ALLOWED_CLASS_SET,
    CLASSIFIER_SCHEMA_VERSION,
    audit_and_partition_offseccyber,
    build_classification_target,
    compute_classification_metrics,
    deterministic_classify,
    format_classification_messages,
    label_quality_tier,
    parse_classification_output,
)

ROOT = Path(__file__).resolve().parent.parent


def _rec(
    rid: str,
    split: str,
    cls: str,
    *,
    backfilled: bool = False,
    cwe: str | None = "CWE-79",
    severity: str | None = "HIGH",
    cves: list[str] | None = None,
    h1_id: str | None = None,
    text: str = "Cross-site scripting issue in search input.",
    prompt_hash: str | None = None,
    content_hash: str | None = None,
    template_hash: str | None = None,
    is_negative: bool = False,
) -> dict:
    return {
        "record_id": rid,
        "split": split,
        "training_source": "qwen_cve",
        "class": cls,
        "class_backfilled": backfilled,
        "cwe": cwe,
        "severity": severity,
        "cvss_score": None,
        "cve_ids": cves or [],
        "h1_id": h1_id,
        "is_negative": is_negative,
        "prompt_hash": prompt_hash or f"ph-{rid}",
        "content_hash": content_hash or f"ch-{rid}",
        "template_hash": template_hash or f"th-{rid}",
        "has_arabic": False,
        "input_text": text,
    }


def test_label_quality_tiers_and_unlabeled_excluded():
    assert label_quality_tier(_rec("1", "train", "xss", backfilled=False)) == "verified_source"
    assert label_quality_tier(_rec("2", "train", "xss", backfilled=True)) == "backfilled_weak"
    assert label_quality_tier(_rec("3", "train", "unlabeled", backfilled=False)) == "unlabeled"
    assert label_quality_tier(_rec("4", "train", "", backfilled=False)) == "unlabeled"


def test_audit_and_partition_removes_all_leakage_keys(tmp_path: Path):
    src = tmp_path / "splits"
    src.mkdir()
    train = [
        _rec("t-clean-ver", "train", "sqli", cves=["CVE-2024-0001"], text="SQL injection in login"),
        _rec("t-clean-weak", "train", "ssrf", backfilled=True, cves=["CVE-2024-0002"], text="SSRF in webhook"),
        _rec("t-unlab", "train", "unlabeled", cves=["CVE-2024-0003"], text="Unlabeled note"),
        _rec("t-leak-cve", "train", "xss", cves=["CVE-2024-9999"], text="Different text same CVE"),
        _rec("t-leak-ph", "train", "xss", prompt_hash="shared-ph", text="Unique text A"),
        _rec("t-leak-ch", "train", "xss", content_hash="shared-ch", text="Unique text B"),
        _rec("t-leak-h1", "train", "xss", h1_id="h1:123", text="Unique text C"),
        _rec("t-leak-tmpl", "train", "xss", template_hash="shared-tmpl", text="Unique text D"),
        _rec("t-leak-near", "train", "xss", text="Reflected XSS! in /profile?"),
        _rec("t-dup-train", "train", "sqli", text="SQL injection in login!"),
    ]
    valid = [
        _rec("v-1", "valid", "xss", cves=["CVE-2024-9999"], prompt_hash="shared-ph", text="Valid item one"),
    ]
    test = [
        _rec("e-1", "test", "xss", content_hash="shared-ch", h1_id="h1:123", template_hash="shared-tmpl", text="Reflected XSS in profile"),
        _rec("e-neg", "test", "invalid_report", cwe="CWE-0", severity="INFO", is_negative=True, text="Not a vulnerability"),
    ]
    for name, rows in (("train", train), ("valid", valid), ("test", test)):
        (src / f"{name}.jsonl").write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")

    out = tmp_path / "classifier"
    manifest = audit_and_partition_offseccyber(src, out, gold_eval_n=2, seed=42)
    assert manifest["schema_version"] == CLASSIFIER_SCHEMA_VERSION
    assert manifest["label_quality_tiers"]["train"]["verified_source_clean"] == 1
    assert manifest["label_quality_tiers"]["train"]["backfilled_weak_clean"] == 1
    assert manifest["label_quality_tiers"]["train"]["unlabeled_excluded"] == 1
    assert manifest["label_quality_tiers"]["train"]["train_internal_near_dup_removed"] == 1
    for key, vals in manifest["residual_cross_split_overlap"].items():
        assert vals["train_valid"] == 0, f"leakage on {key} train_valid"
        assert vals["train_test"] == 0, f"leakage on {key} train_test"


def test_classification_schema_preserves_provenance_and_rejects_authority_violation():
    rec = _rec("10", "train", "sqli", cwe="CWE-89", severity=None, text="SQL injection via id")
    sys_t, usr_t = format_classification_messages(rec)
    assert "authoritative_decision=false" in sys_t
    assert "cwe_ref=CWE-89" in usr_t

    tgt = build_classification_target(rec)
    assert tgt["advisory_only"] is True
    assert tgt["authoritative_decision"] is False
    assert tgt["predicted_class"] == "sqli"
    assert tgt["cwe"] == "CWE-89"
    assert tgt["severity"] is None
    assert tgt["label_provenance"] == "source_verified"

    ok, parsed, err = parse_classification_output(json.dumps(tgt))
    assert ok and err is None and parsed["predicted_class"] == "sqli"

    bad_auth = dict(tgt, authoritative_decision=True)
    ok2, _, err2 = parse_classification_output(json.dumps(bad_auth))
    assert not ok2 and err2 == "authority_violation"

    # Legacy QLoRA v2 schema key `class` is accepted gracefully for cross-model comparison
    legacy = json.dumps({"class": "unlabeled", "cwe": None, "severity": None, "is_negative": False, "abstain": True})
    ok3, p3, _ = parse_classification_output(legacy)
    assert ok3 and p3["predicted_class"] == "abstain" and p3["abstain"] is True


def test_deterministic_baseline_and_metrics():
    r1 = _rec("d1", "test", "sqli", cwe="CWE-89", text="Blind SQL injection in query param")
    r2 = _rec("d2", "test", "access_control", cwe=None, severity=None, text="Completely opaque memo text")
    p1 = deterministic_classify(r1)
    p2 = deterministic_classify(r2)
    assert p1["predicted_class"] == "sqli" and p1["authoritative_decision"] is False
    assert p2["predicted_class"] == "abstain" and p2["abstain"] is True
    assert p1["predicted_class"] in ALLOWED_CLASS_SET

    m = compute_classification_metrics(
        y_true=["sqli", "xss", "invalid_report"],
        y_pred=["sqli", "abstain", "invalid_report"],
        confidences=[0.8, 0.2, 0.9],
        abstentions=[False, True, False],
        valid_json_flags=[True, True, True],
        latencies_ms=[1.0, 2.0, 3.0],
        is_negative_flags=[False, False, True],
    )
    assert m["n"] == 3
    assert m["accuracy"] == 0.6667
    assert m["json_validity_rate"] == 1.0
    assert m["abstention_count"] == 1
    assert m["negative_rejection_rate"] == 1.0
    assert 0.0 <= m["ece_10bin"] <= 1.0


def test_committed_audit_manifest_has_zero_train_leakage():
    audit_path = ROOT / "docs" / "offseccyber-classifier-dataset-audit.json"
    assert audit_path.is_file()
    data = json.loads(audit_path.read_text(encoding="utf-8"))
    for key, vals in data["residual_cross_split_overlap"].items():
        assert vals["train_valid"] == 0, f"train_valid leak on {key}"
        assert vals["train_test"] == 0, f"train_test leak on {key}"
    assert data["label_quality_tiers"]["train"]["unlabeled_excluded"] > 0
    assert data["label_quality_tiers"]["test"]["template_heldout_verified"] > 0
