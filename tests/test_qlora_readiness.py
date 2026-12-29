"""Zero-skip validation tests for QLoRA full-dataset readiness manifest and policy."""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_qlora_full_dataset_readiness_manifest_consistent():
    p = ROOT / "docs" / "qlora-full-dataset-readiness.json"
    assert p.is_file()
    data = json.loads(p.read_text(encoding="utf-8"))

    assert data["training_executed_in_this_phase"] is False
    assert data["readiness_decision"]["dataset_readiness"] == "GO"
    assert data["readiness_decision"]["local_rtx3060_single_session_full_training"] == "NO-GO"

    # All 4 distinct models (5 entries incl. selected export copy) verified valid & unchanged
    adapters = {a["label"]: a for a in data["existing_adapters_preserved"]}
    for label in (
        "qlora_v1_bilingual_explainer",
        "qlora_v2_mixed_pilot",
        "classifier_stage1_arm_a_verified",
        "classifier_stage1_arm_b_verified_weak",
        "classifier_selected_export",
    ):
        assert adapters[label]["valid"] is True
        assert adapters[label]["matches_expected_sha256"] is True

    # Zero residual cross-split train leakage
    for key, ov in data["residual_cross_split_overlap"].items():
        assert ov["train_valid"] == 0, f"train_valid leak on {key}"
        assert ov["train_test"] == 0, f"train_test leak on {key}"

    # Multi-metric selection policy forbids Accuracy alone
    pol = data["model_selection_policy"]
    assert pol["accuracy_alone_forbidden"] is True
    for req in ("macro_f1_target", "ece_10bin_max", "weak_label_sensitivity", "abstention_and_negatives", "test_isolation"):
        assert req in pol["mandatory_gates"]

    # Verified vs weak estimates kept distinct
    ce = data["compute_and_storage_estimate"]
    assert ce["verified_only_full_epoch"]["train_count"] == data["split_counts"]["train_verified_clean"]
    assert ce["verified_plus_weak_full_epoch"]["train_count"] == data["split_counts"]["train_total_eligible"]
