"""GPU throughput calibration and QLoRA security classifier training (Phase 1).

Uses ONLY verified Windows RTX 3060 6 GB safe settings:
- optim="adamw_torch" (NO paged_adamw_8bit to avoid WDDM driver deadlock)
- save_only_model=True
- gradient_checkpointing_kwargs={"use_reentrant": False}
- NO background nvidia-smi polling thread (uses pre/post snapshot + torch peak)

Supports resumable staged full-dataset training via ``--max-train-samples`` and
``--resume-from-checkpoint``.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ai_intelligence.dataset import BASE_MODEL_ID, BASE_MODEL_REVISION
from ai_intelligence.offseccyber import OFFSECCYBER_REVISION
from ai_intelligence.offseccyber_classifier import (
    CLASSIFIER_RUN_ID,
    STAGE1_VERIFIED_RUN_ID,
    STAGE1_VERIFIED_WEAK_RUN_ID,
    _load_jsonl,
    _select_stratified,
    build_classification_target,
    format_classification_messages,
)
from ai_intelligence.qlora_pipeline import (
    QWEN25_15B_EXPECTED_LORA_TENSORS,
    _query_nvidia_smi,
    inspect_training_environment,
    resolve_cached_model_revision,
    verify_adapter_artifact,
)


def _prepare_rows(records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for r in records:
        sys_t, usr_t = format_classification_messages(r)
        tgt = build_classification_target(r)
        out.append({
            "id": r.get("record_id"),
            "class": tgt["predicted_class"],
            "label_provenance": tgt["label_provenance"],
            "system": sys_t,
            "user": usr_t,
            "assistant": json.dumps(tgt, ensure_ascii=False),
        })
    return out


def _build_datasets(tok, train_rows, valid_rows, max_seq_length: int):
    import torch
    from torch.utils.data import Dataset as TorchDataset

    def encode(row: Dict[str, Any]) -> Dict[str, List[int]]:
        prompt_msgs = [
            {"role": "system", "content": row["system"]},
            {"role": "user", "content": row["user"]},
        ]
        prompt = tok.apply_chat_template(prompt_msgs, tokenize=False, add_generation_prompt=True)
        full = prompt + row["assistant"] + (tok.eos_token or "")
        p_ids = tok(prompt, add_special_tokens=False)["input_ids"]
        f_ids = tok(full, add_special_tokens=False, truncation=True, max_length=max_seq_length)["input_ids"]
        cut = min(len(p_ids), len(f_ids))
        labels = [-100] * cut + f_ids[cut:]
        return {"input_ids": f_ids, "labels": labels, "attention_mask": [1] * len(f_ids)}

    class _DS(TorchDataset):
        def __init__(self, rows):
            self.data = [encode(r) for r in rows]

        def __len__(self):
            return len(self.data)

        def __getitem__(self, i):
            return self.data[i]

    def collate(batch):
        mx = max(len(x["input_ids"]) for x in batch)
        ids, lab, mask = [], [], []
        for x in batch:
            pad = mx - len(x["input_ids"])
            ids.append(x["input_ids"] + [tok.pad_token_id] * pad)
            lab.append(x["labels"] + [-100] * pad)
            mask.append(x["attention_mask"] + [0] * pad)
        return {
            "input_ids": torch.tensor(ids, dtype=torch.long),
            "labels": torch.tensor(lab, dtype=torch.long),
            "attention_mask": torch.tensor(mask, dtype=torch.long),
        }

    return _DS(train_rows), _DS(valid_rows), collate


def run_single_training(
    *,
    run_id: str,
    train_records: List[Dict[str, Any]],
    valid_records: List[Dict[str, Any]],
    training_scope: str,
    arm_name: str,
    max_seq_length: int = 320,
    batch_size: int = 4,
    grad_accum: int = 4,
    epochs: float = 1.0,
    learning_rate: float = 1.5e-4,
    seed: int = 42,
    max_steps: int = -1,
    resume_from_checkpoint: Optional[str] = None,
    save_adapter: bool = True,
) -> Dict[str, Any]:
    import torch
    from peft import LoraConfig, get_peft_model, prepare_model_for_kbit_training
    from transformers import (
        AutoModelForCausalLM,
        AutoTokenizer,
        BitsAndBytesConfig,
        Trainer,
        TrainingArguments,
    )

    run_dir = (ROOT / "artifacts" / "qlora" / run_id).resolve()
    protected = {
        (ROOT / "artifacts" / "qlora" / "run-20261229-qwen25-1.5b-r16-s42").resolve(),
        (ROOT / "artifacts" / "qlora" / "run-offseccyber-qwen25-1.5b-qlora-v2").resolve(),
    }
    if run_dir in protected:
        raise ValueError(f"Refusing to overwrite protected adapter directory: {run_dir}")

    run_dir.mkdir(parents=True, exist_ok=True)
    adapter_dir = run_dir / "qlora_adapter"
    ckpt_dir = run_dir / "checkpoints"
    if save_adapter:
        adapter_dir.mkdir(parents=True, exist_ok=True)
        ckpt_dir.mkdir(parents=True, exist_ok=True)

    tok = AutoTokenizer.from_pretrained(BASE_MODEL_ID, local_files_only=True)
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    tok.padding_side = "right"
    model_rev = resolve_cached_model_revision(BASE_MODEL_ID) or BASE_MODEL_REVISION

    train_rows = _prepare_rows(train_records)
    valid_rows = _prepare_rows(valid_records)
    train_ds, valid_ds, collate = _build_datasets(tok, train_rows, valid_rows, max_seq_length)

    bnb = BitsAndBytesConfig(
        load_in_4bit=True,
        bnb_4bit_quant_type="nf4",
        bnb_4bit_compute_dtype=torch.float16,
        bnb_4bit_use_double_quant=True,
    )
    torch.manual_seed(seed)
    torch.cuda.manual_seed_all(seed)
    if torch.cuda.is_available():
        torch.cuda.reset_peak_memory_stats()

    wall_start = time.perf_counter()
    gpu_pre = _query_nvidia_smi()

    base = AutoModelForCausalLM.from_pretrained(
        BASE_MODEL_ID,
        quantization_config=bnb,
        device_map={"": 0},
        torch_dtype=torch.float16,
        local_files_only=True,
    )
    base.config.use_cache = False
    base = prepare_model_for_kbit_training(
        base,
        use_gradient_checkpointing=True,
        gradient_checkpointing_kwargs={"use_reentrant": False},
    )
    lora_cfg = LoraConfig(
        r=16,
        lora_alpha=32,
        lora_dropout=0.05,
        bias="none",
        task_type="CAUSAL_LM",
        target_modules=["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"],
    )
    model = get_peft_model(base, lora_cfg)
    trainable_params, total_params = model.get_nb_trainable_parameters()

    args = TrainingArguments(
        output_dir=str(ckpt_dir),
        num_train_epochs=epochs,
        max_steps=max_steps,
        learning_rate=learning_rate,
        lr_scheduler_type="cosine",
        warmup_ratio=0.05,
        per_device_train_batch_size=batch_size,
        per_device_eval_batch_size=4,
        gradient_accumulation_steps=grad_accum,
        gradient_checkpointing=True,
        gradient_checkpointing_kwargs={"use_reentrant": False},
        fp16=True,
        logging_steps=max(1, 10 if max_steps < 0 else 5),
        eval_strategy="epoch" if (save_adapter and max_steps < 0) else "no",
        save_strategy="epoch" if (save_adapter and max_steps < 0) else "no",
        save_only_model=True,
        save_total_limit=2,
        load_best_model_at_end=False,
        prediction_loss_only=True,
        optim="adamw_torch",
        seed=seed,
        report_to="none",
        dataloader_num_workers=0,
    )
    trainer = Trainer(
        model=model,
        args=args,
        train_dataset=train_ds,
        eval_dataset=valid_ds if (save_adapter and max_steps < 0) else None,
        data_collator=collate,
    )

    train_out = trainer.train(resume_from_checkpoint=resume_from_checkpoint)
    duration_s = round(time.perf_counter() - wall_start, 2)
    train_runtime_s = float(train_out.metrics.get("train_runtime", duration_s))
    samples_processed = (
        max_steps * batch_size * grad_accum
        if max_steps > 0
        else int(len(train_rows) * epochs)
    )
    samples_per_sec = round(samples_processed / max(0.1, train_runtime_s), 3)
    gpu_post = _query_nvidia_smi()
    peak_alloc_mib = round(torch.cuda.max_memory_allocated() / (1024 * 1024), 1)
    peak_res_mib = round(torch.cuda.max_memory_reserved() / (1024 * 1024), 1)

    eval_loss_final = None
    if save_adapter and max_steps < 0:
        eval_metrics = trainer.evaluate(eval_dataset=valid_ds)
        eval_loss_final = round(float(eval_metrics.get("eval_loss", 0.0)), 4)

    train_hist = [
        {"step": e.get("step"), "epoch": e.get("epoch"), "loss": e.get("loss")}
        for e in trainer.state.log_history
        if "loss" in e
    ]
    eval_hist = [
        {"step": e.get("step"), "epoch": e.get("epoch"), "eval_loss": e.get("eval_loss")}
        for e in trainer.state.log_history
        if "eval_loss" in e
    ]

    av = None
    if save_adapter:
        trainer.model.save_pretrained(str(adapter_dir))
        tok.save_pretrained(str(adapter_dir))
        with (run_dir / "training_log.jsonl").open("w", encoding="utf-8") as fh:
            for e in trainer.state.log_history:
                fh.write(json.dumps(e, ensure_ascii=False) + "\n")
        av = verify_adapter_artifact(
            adapter_dir,
            expected_base_model=BASE_MODEL_ID,
            expected_tensor_count=QWEN25_15B_EXPECTED_LORA_TENSORS,
            expected_min_bytes=10_000_000,
        )

    summary: Dict[str, Any] = {
        "run_id": run_id,
        "arm": arm_name,
        "training_scope": training_scope,
        "task_role": "advisory_security_classification_only",
        "language_scope": "English-focused",
        "base_model_id": BASE_MODEL_ID,
        "model_revision": model_rev,
        "offseccyber_revision": OFFSECCYBER_REVISION,
        "train_count": len(train_rows),
        "valid_count": len(valid_rows),
        "train_provenance_counts": dict(Counter(r["label_provenance"] for r in train_rows)),
        "train_classes": len(set(r["class"] for r in train_rows)),
        "global_steps": trainer.state.global_step,
        "epochs_completed": trainer.state.epoch,
        "effective_batch_size": batch_size * grad_accum,
        "batch_size": batch_size,
        "grad_accum": grad_accum,
        "max_seq_length": max_seq_length,
        "learning_rate": learning_rate,
        "optim": "adamw_torch",
        "save_only_model": True,
        "seed": seed,
        "trainable_params": trainable_params,
        "total_params": total_params,
        "train_runtime_seconds": round(train_runtime_s, 2),
        "wall_duration_seconds": duration_s,
        "samples_per_sec": samples_per_sec,
        "final_train_loss": train_hist[-1]["loss"] if train_hist else None,
        "mean_train_loss": round(float(train_out.training_loss), 4),
        "final_validation_loss": eval_loss_final,
        "train_loss_history": train_hist,
        "eval_loss_history": eval_hist,
        "peak_cuda_allocated_mib": peak_alloc_mib,
        "peak_cuda_reserved_mib": peak_res_mib,
        "gpu_pre": gpu_pre,
        "gpu_post": gpu_post,
        "adapter_verification": av,
    }
    if save_adapter:
        (run_dir / "training_metadata.json").write_text(
            json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )

    del trainer, model, base
    torch.cuda.empty_cache()
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Calibrate and train OffsecCyber QLoRA classifier")
    parser.add_argument("--mode", choices=["calibrate", "ablation", "single"], required=True)
    parser.add_argument("--data-dir", default=str(ROOT / "data" / "datasets" / "offseccyber" / "classifier"))
    parser.add_argument("--verified-n", type=int, default=1600)
    parser.add_argument("--weak-extra-n", type=int, default=800)
    parser.add_argument("--valid-n", type=int, default=200)
    parser.add_argument("--max-seq-length", type=int, default=320)
    parser.add_argument("--batch-size", type=int, default=4)
    parser.add_argument("--grad-accum", type=int, default=4)
    parser.add_argument("--epochs", type=float, default=1.0)
    parser.add_argument("--lr", type=float, default=1.5e-4)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--cal-steps", type=int, default=15)
    parser.add_argument("--run-id", default=CLASSIFIER_RUN_ID)
    parser.add_argument("--include-weak", action="store_true")
    parser.add_argument("--max-train-samples", type=int, default=0)
    parser.add_argument("--resume-from-checkpoint", default=None)
    args = parser.parse_args()

    data_dir = Path(args.data_dir)
    train_ver = _load_jsonl(data_dir / "train_verified_clean.jsonl")
    train_weak = _load_jsonl(data_dir / "train_weak_clean.jsonl")
    valid_ver = _load_jsonl(data_dir / "valid_verified.jsonl")

    env_info = inspect_training_environment(workspace_root=ROOT)
    if not env_info["ready_to_train"]:
        print(json.dumps({"blocked": True, "hard_blockers": env_info["hard_blockers"]}, indent=2))
        sys.exit(2)

    if args.mode == "calibrate":
        sample_tr = _select_stratified(train_ver, max_n=max(256, args.cal_steps * args.batch_size * args.grad_accum + 16), seed=args.seed)
        sample_va = _select_stratified(valid_ver, max_n=64, seed=args.seed)
        cal = run_single_training(
            run_id="_calibration_tmp",
            train_records=sample_tr,
            valid_records=sample_va,
            training_scope="throughput_calibration_only",
            arm_name="calibration",
            max_seq_length=args.max_seq_length,
            batch_size=args.batch_size,
            grad_accum=args.grad_accum,
            epochs=1.0,
            learning_rate=args.lr,
            seed=args.seed,
            max_steps=args.cal_steps,
            save_adapter=False,
        )
        # Clean tmp calibration dir
        shutil.rmtree(ROOT / "artifacts" / "qlora" / "_calibration_tmp", ignore_errors=True)
        sps = cal["samples_per_sec"]
        eta_ver_min = round(len(train_ver) / max(0.01, sps) / 60.0, 1)
        eta_all_min = round((len(train_ver) + len(train_weak)) / max(0.01, sps) / 60.0, 1)
        cal["projection"] = {
            "full_verified_rows": len(train_ver),
            "full_verified_plus_weak_rows": len(train_ver) + len(train_weak),
            "estimated_epoch_minutes_verified": eta_ver_min,
            "estimated_epoch_minutes_verified_plus_weak": eta_all_min,
        }
        out_path = ROOT / "artifacts" / "qlora" / "classifier_throughput_calibration.json"
        out_path.write_text(json.dumps(cal, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(cal, indent=2))
        return

    valid_sel = _select_stratified(valid_ver, max_n=args.valid_n, seed=args.seed + 10)

    if args.mode == "ablation":
        ver_sel = _select_stratified(train_ver, max_n=args.verified_n, seed=args.seed)
        weak_sel = _select_stratified(train_weak, max_n=args.weak_extra_n, seed=args.seed + 1, ensure_negatives=False)
        scope = "stage1_stratified_ablation" if args.verified_n < len(train_ver) else "full_verified_dataset"

        print(f"=== ARM A: verified-only (n={len(ver_sel)}, valid={len(valid_sel)}) ===", flush=True)
        arm_a = run_single_training(
            run_id=STAGE1_VERIFIED_RUN_ID,
            train_records=ver_sel,
            valid_records=valid_sel,
            training_scope=scope,
            arm_name="verified_only",
            max_seq_length=args.max_seq_length,
            batch_size=args.batch_size,
            grad_accum=args.grad_accum,
            epochs=args.epochs,
            learning_rate=args.lr,
            seed=args.seed,
        )

        print(f"=== ARM B: verified+weak (n={len(ver_sel)+len(weak_sel)}, valid={len(valid_sel)}) ===", flush=True)
        combined = list(ver_sel) + list(weak_sel)
        arm_b = run_single_training(
            run_id=STAGE1_VERIFIED_WEAK_RUN_ID,
            train_records=combined,
            valid_records=valid_sel,
            training_scope=scope,
            arm_name="verified_plus_weak",
            max_seq_length=args.max_seq_length,
            batch_size=args.batch_size,
            grad_accum=args.grad_accum,
            epochs=args.epochs,
            learning_rate=args.lr,
            seed=args.seed,
        )

        # Select strictly on validation loss (NEVER test!)
        a_loss = arm_a["final_validation_loss"] if arm_a["final_validation_loss"] is not None else 999.0
        b_loss = arm_b["final_validation_loss"] if arm_b["final_validation_loss"] is not None else 999.0
        winner = arm_a if a_loss <= b_loss else arm_b
        winner_src = ROOT / "artifacts" / "qlora" / winner["run_id"] / "qlora_adapter"
        canon_dir = ROOT / "artifacts" / "qlora" / CLASSIFIER_RUN_ID
        canon_adapter = canon_dir / "qlora_adapter"
        if canon_adapter.exists():
            shutil.rmtree(canon_adapter)
        shutil.copytree(winner_src, canon_adapter)
        canon_meta = {
            **winner,
            "run_id": CLASSIFIER_RUN_ID,
            "selected_from_run_id": winner["run_id"],
            "selection_criterion": "lowest_validation_loss_on_valid_verified (test set untouched)",
            "ablation_comparison": {
                "arm_a_verified_only": {"run_id": arm_a["run_id"], "train_count": arm_a["train_count"], "valid_loss": arm_a["final_validation_loss"], "duration_s": arm_a["wall_duration_seconds"]},
                "arm_b_verified_plus_weak": {"run_id": arm_b["run_id"], "train_count": arm_b["train_count"], "valid_loss": arm_b["final_validation_loss"], "duration_s": arm_b["wall_duration_seconds"]},
            },
            "adapter_verification": verify_adapter_artifact(
                canon_adapter,
                expected_base_model=BASE_MODEL_ID,
                expected_tensor_count=QWEN25_15B_EXPECTED_LORA_TENSORS,
                expected_min_bytes=10_000_000,
            ),
        }
        (canon_dir / "training_metadata.json").write_text(
            json.dumps(canon_meta, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        out_path = ROOT / "artifacts" / "qlora" / "classifier_ablation_summary.json"
        out_path.write_text(json.dumps({"arm_a": arm_a, "arm_b": arm_b, "selected": canon_meta}, indent=2) + "\n", encoding="utf-8")
        print(json.dumps({"selected": winner["run_id"], "a_valid_loss": a_loss, "b_valid_loss": b_loss}, indent=2))
        return

    # Single staged run
    pool = list(train_ver) + (list(train_weak) if args.include_weak else [])
    if args.max_train_samples and args.max_train_samples < len(pool):
        pool = _select_stratified(pool, max_n=args.max_train_samples, seed=args.seed)
        scope = f"staged_subset_{len(pool)}_of_{len(train_ver) + (len(train_weak) if args.include_weak else 0)}"
    else:
        scope = "full_verified_plus_weak_dataset" if args.include_weak else "full_verified_dataset"
    res = run_single_training(
        run_id=args.run_id,
        train_records=pool,
        valid_records=valid_ver if scope.startswith("full_") else valid_sel,
        training_scope=scope,
        arm_name="verified_plus_weak" if args.include_weak else "verified_only",
        max_seq_length=args.max_seq_length,
        batch_size=args.batch_size,
        grad_accum=args.grad_accum,
        epochs=args.epochs,
        learning_rate=args.lr,
        seed=args.seed,
        resume_from_checkpoint=args.resume_from_checkpoint,
    )
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
