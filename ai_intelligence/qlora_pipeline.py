"""Reproducible QLoRA fine-tuning pipeline, preflight checker, and adapter verifier.

Designed for Python 3.10.11 compatibility:
- Importing, validating configs, checking environment readiness, exporting the
  synthetic contract dataset, and verifying ``.safetensors`` PEFT adapter
  artifacts require ZERO heavy ML dependencies (pure Python stdlib + Pydantic).
- Actual GPU training runs ONLY when ``torch``, CUDA, ``transformers``,
  ``peft``, ``accelerate``, ``bitsandbytes``, and ``safetensors`` are installed
  and the exact approved base model (``Qwen/Qwen2.5-1.5B-Instruct``, Apache-2.0)
  is available. It never silently substitutes another base model and never
  fabricates training results.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import importlib.util
import json
import os
import shutil
import struct
import subprocess
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .dataset import (
    BASE_MODEL_ID,
    DATASET_ID,
    HISTORICAL_ADAPTER_BYTES,
    HISTORICAL_ADAPTER_SHA256,
    SEED,
    SYSTEM,
    build_contract_splits,
    export_dataset_artifacts,
    inspect_external_real_eval,
)

APPROVED_BASE_MODELS: Dict[str, str] = {
    "Qwen/Qwen2.5-1.5B-Instruct": "Apache-2.0",
}

REJECTED_BASE_MODELS: Dict[str, str] = {
    "Qwen/Qwen2.5-3B-Instruct": "Qwen Research License (non-commercial restriction)",
    "Qwen/Qwen2.5-3B": "Qwen Research License (non-commercial restriction)",
}

DEFAULT_PINNED_DEPS: Dict[str, str] = {
    "transformers": "4.53.3",
    "peft": "0.16.0",
    "accelerate": "1.8.1",
    "bitsandbytes": "0.48.2",
    "trl": "0.19.1",
}

REQUIRED_ADAPTER_FILES = ("adapter_config.json", "adapter_model.safetensors")
REQUIRED_TRAINING_PACKAGES = (
    "torch",
    "transformers",
    "peft",
    "accelerate",
    "bitsandbytes",
    "trl",
    "safetensors",
)


@dataclass(frozen=True)
class QLoRATrainingConfig:
    """Explicit, reproducible QLoRA configuration for the contract explainer."""

    base_model_id: str = BASE_MODEL_ID
    tokenizer_id: str = BASE_MODEL_ID
    base_model_license: str = "Apache-2.0"
    dataset_id: str = DATASET_ID
    seed: int = SEED
    lora_r: int = 16
    lora_alpha: int = 32
    lora_dropout: float = 0.05
    bias: str = "none"
    target_modules: Tuple[str, ...] = (
        "q_proj",
        "k_proj",
        "v_proj",
        "o_proj",
        "gate_proj",
        "up_proj",
        "down_proj",
    )
    quant_type: str = "nf4"
    use_double_quant: bool = True
    compute_dtype: str = "float16"
    num_train_epochs: int = 3
    learning_rate: float = 1e-4
    lr_scheduler_type: str = "cosine"
    warmup_ratio: float = 0.03
    per_device_train_batch_size: int = 4
    gradient_accumulation_steps: int = 2
    max_seq_length: int = 768
    max_new_tokens: int = 220
    optim: str = "paged_adamw_8bit"
    pinned_dependencies: Dict[str, str] = field(
        default_factory=lambda: dict(DEFAULT_PINNED_DEPS)
    )

    def __post_init__(self) -> None:
        if self.base_model_id in REJECTED_BASE_MODELS:
            raise ValueError(
                f"Base model {self.base_model_id!r} is rejected: "
                f"{REJECTED_BASE_MODELS[self.base_model_id]}"
            )
        if self.base_model_id not in APPROVED_BASE_MODELS:
            raise ValueError(
                f"Unapproved base model {self.base_model_id!r}. "
                f"Approved: {sorted(APPROVED_BASE_MODELS)}; silent substitution forbidden."
            )
        if self.tokenizer_id != self.base_model_id:
            raise ValueError("tokenizer_id must match base_model_id")
        if self.base_model_license != APPROVED_BASE_MODELS[self.base_model_id]:
            raise ValueError("base_model_license mismatch for approved model")
        if self.lora_r <= 0 or self.lora_alpha <= 0:
            raise ValueError("lora_r and lora_alpha must be positive")
        if not (0.0 <= self.lora_dropout < 1.0):
            raise ValueError("lora_dropout must be in [0, 1)")
        if not self.target_modules:
            raise ValueError("target_modules must not be empty")
        if self.quant_type != "nf4":
            raise ValueError("quant_type must be 'nf4'")
        if self.num_train_epochs <= 0:
            raise ValueError("num_train_epochs must be positive")
        if self.learning_rate <= 0:
            raise ValueError("learning_rate must be positive")
        if self.max_seq_length < 256:
            raise ValueError("max_seq_length must be >= 256")

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["target_modules"] = list(self.target_modules)
        return data


def _query_nvidia_smi() -> Dict[str, Any]:
    exe = shutil.which("nvidia-smi")
    if not exe:
        return {"available": False, "gpus": [], "reason": "nvidia-smi_not_found"}
    try:
        proc = subprocess.run(
            [
                exe,
                "--query-gpu=name,memory.total,memory.free,driver_version",
                "--format=csv,noheader,nounits",
            ],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return {"available": False, "gpus": [], "reason": "nvidia-smi_empty"}
        gpus: List[Dict[str, Any]] = []
        for line in proc.stdout.strip().splitlines():
            parts = [p.strip() for p in line.split(",")]
            if len(parts) >= 4:
                gpus.append({
                    "name": parts[0],
                    "memory_total_mib": int(float(parts[1])),
                    "memory_free_mib": int(float(parts[2])),
                    "driver_version": parts[3],
                })
        return {"available": bool(gpus), "gpus": gpus, "reason": None}
    except Exception as exc:
        return {"available": False, "gpus": [], "reason": f"nvidia-smi_error:{type(exc).__name__}"}


def _hf_cache_dir() -> Path:
    hf_home = (os.environ.get("HF_HOME") or "").strip()
    if hf_home:
        return Path(hf_home) / "hub"
    hub_cache = (os.environ.get("HUGGINGFACE_HUB_CACHE") or "").strip()
    if hub_cache:
        return Path(hub_cache)
    return Path.home() / ".cache" / "huggingface" / "hub"


def _inspect_hf_cache(base_model_id: str) -> Dict[str, Any]:
    hub = _hf_cache_dir()
    slug = "models--" + base_model_id.replace("/", "--")
    target = hub / slug
    other_models: List[str] = []
    if hub.is_dir():
        other_models = sorted(
            p.name for p in hub.iterdir()
            if p.is_dir() and p.name.startswith("models--") and p.name != slug
        )
    has_weights = False
    if (target / "snapshots").is_dir():
        for f in (target / "snapshots").rglob("*"):
            if f.is_file() and f.suffix in {".safetensors", ".bin"} and f.stat().st_size > 1_000_000:
                has_weights = True
                break
    return {
        "cache_dir": str(hub),
        "target_model_id": base_model_id,
        "target_cached": has_weights,
        "other_cached_models_not_substituted": other_models,
    }


def _find_historical_adapter(workspace_root: Path) -> Dict[str, Any]:
    search_dirs = [
        workspace_root / "models" / "adapters",
        workspace_root / "models",
    ]
    found: List[Path] = []
    for base in search_dirs:
        if base.is_dir():
            found.extend(base.rglob("adapter_model.safetensors"))
    for path in found:
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        size = path.stat().st_size
        return {
            "present": True,
            "path": str(path),
            "bytes": size,
            "sha256": digest,
            "matches_historical_v4": (
                digest == HISTORICAL_ADAPTER_SHA256 and size == HISTORICAL_ADAPTER_BYTES
            ),
        }
    return {
        "present": False,
        "expected_bytes": HISTORICAL_ADAPTER_BYTES,
        "expected_sha256": HISTORICAL_ADAPTER_SHA256,
        "note": (
            "Historical v4 QLoRA adapter (73,911,112 bytes) is excluded from both "
            "repositories' Git history and was not found locally. Never fabricated."
        ),
    }


def inspect_training_environment(
    config: Optional[QLoRATrainingConfig] = None,
    *,
    workspace_root: Optional[Path] = None,
) -> Dict[str, Any]:
    """Inspect Python, ML libraries, GPU, disk, HF cache, and historical artifacts."""
    cfg = config or QLoRATrainingConfig()
    root = Path(workspace_root or Path(__file__).resolve().parent.parent).resolve()

    packages: Dict[str, Dict[str, Any]] = {}
    missing_pkgs: List[str] = []
    for pkg in REQUIRED_TRAINING_PACKAGES:
        spec = importlib.util.find_spec(pkg)
        if spec is None:
            packages[pkg] = {"installed": False, "version": None}
            missing_pkgs.append(pkg)
        else:
            try:
                ver = importlib.metadata.version(pkg)
            except importlib.metadata.PackageNotFoundError:
                ver = "unknown"
            packages[pkg] = {"installed": True, "version": ver}

    gpu = _query_nvidia_smi()
    cuda_available_via_torch: Optional[bool] = None
    if packages["torch"]["installed"]:
        try:
            import torch  # type: ignore[import-not-found]
            cuda_available_via_torch = bool(torch.cuda.is_available())
        except Exception:
            cuda_available_via_torch = False

    disk_workspace = shutil.disk_usage(str(root))
    disk_home = shutil.disk_usage(str(Path.home()))
    hf_cache = _inspect_hf_cache(cfg.base_model_id)
    historical_adapter = _find_historical_adapter(root)
    external_eval = inspect_external_real_eval(root)

    blockers: List[str] = []
    if missing_pkgs:
        blockers.append(f"missing_training_packages:{','.join(missing_pkgs)}")
    if not gpu["available"]:
        blockers.append("no_cuda_gpu_detected")
    elif cuda_available_via_torch is False:
        blockers.append("torch_cuda_unavailable")
    if not hf_cache["target_cached"]:
        blockers.append(f"base_model_not_cached:{cfg.base_model_id}")
    if sys.platform == "win32":
        blockers.append("note_bitsandbytes_windows_verification_required_before_training")

    # Ready strictly requires all ML packages, CUDA GPU, and cached base model.
    hard_blockers = [b for b in blockers if not b.startswith("note_")]
    return {
        "checked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "python": {
            "version": sys.version.split()[0],
            "executable": sys.executable,
            "platform": sys.platform,
        },
        "gpu": gpu,
        "torch_cuda_available": cuda_available_via_torch,
        "storage": {
            "workspace_free_gb": round(disk_workspace.free / (1024 ** 3), 2),
            "home_free_gb": round(disk_home.free / (1024 ** 3), 2),
        },
        "packages": packages,
        "huggingface_cache": hf_cache,
        "historical_v4_adapter": historical_adapter,
        "external_real_eval_124": external_eval,
        "base_model_id": cfg.base_model_id,
        "base_model_license": cfg.base_model_license,
        "ready_to_train": len(hard_blockers) == 0,
        "blockers": blockers,
        "hard_blockers": hard_blockers,
    }


def verify_adapter_artifact(
    adapter_dir: str | Path,
    *,
    expected_base_model: str = BASE_MODEL_ID,
    expected_sha256: Optional[str] = None,
) -> Dict[str, Any]:
    """Pure-stdlib integrity verification for a PEFT LoRA adapter directory.

    Validates ``adapter_config.json`` fields and parses the binary
    ``.safetensors`` header to verify tensor bounds and presence of ``lora_A`` /
    ``lora_B`` tensors without requiring ``torch`` or ``peft``.
    """
    root = Path(adapter_dir)
    issues: List[str] = []
    if not root.is_dir():
        return {"valid": False, "path": str(root), "issues": ["adapter_dir_not_found"]}

    cfg_path = root / "adapter_config.json"
    weights_path = root / "adapter_model.safetensors"
    for name, path in (("adapter_config.json", cfg_path), ("adapter_model.safetensors", weights_path)):
        if not path.is_file() or path.stat().st_size == 0:
            issues.append(f"missing_or_empty:{name}")
    if issues:
        return {"valid": False, "path": str(root), "issues": issues}

    try:
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        if not isinstance(cfg, dict):
            raise ValueError("adapter_config.json must be an object")
    except Exception as exc:
        return {"valid": False, "path": str(root), "issues": [f"invalid_adapter_config:{exc}"]}

    if str(cfg.get("peft_type") or "").upper() != "LORA":
        issues.append(f"unsupported_peft_type:{cfg.get('peft_type')!r}")
    base = str(cfg.get("base_model_name_or_path") or "")
    if expected_base_model and base != expected_base_model:
        issues.append(f"base_model_mismatch:{base!r}!={expected_base_model!r}")
    if not isinstance(cfg.get("r"), int) or cfg["r"] <= 0:
        issues.append("invalid_lora_r")
    if not isinstance(cfg.get("lora_alpha"), (int, float)) or cfg["lora_alpha"] <= 0:
        issues.append("invalid_lora_alpha")
    if not cfg.get("target_modules"):
        issues.append("missing_target_modules")

    raw_size = weights_path.stat().st_size
    sha256_hash = hashlib.sha256()
    with weights_path.open("rb") as fh:
        header_len_bytes = fh.read(8)
        if len(header_len_bytes) != 8:
            issues.append("safetensors_header_truncated")
            header_dict: Dict[str, Any] = {}
        else:
            header_len = struct.unpack("<Q", header_len_bytes)[0]
            if header_len <= 0 or header_len > 64 * 1024 * 1024 or (8 + header_len) > raw_size:
                issues.append("safetensors_header_length_invalid")
                header_dict = {}
            else:
                header_bytes = fh.read(header_len)
                try:
                    header_dict = json.loads(header_bytes.decode("utf-8"))
                    if not isinstance(header_dict, dict):
                        raise ValueError("header must be object")
                except Exception as exc:
                    issues.append(f"safetensors_header_json_invalid:{exc}")
                    header_dict = {}
        # Compute full file SHA-256 without loading entire file into RAM at once.
        fh.seek(0)
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            sha256_hash.update(chunk)

    data_region_size = raw_size - (8 + (struct.unpack("<Q", header_len_bytes)[0] if len(header_len_bytes) == 8 else 0))
    tensor_count = 0
    has_lora_a = False
    has_lora_b = False
    for name, meta in header_dict.items():
        if name == "__metadata__":
            continue
        if not isinstance(meta, dict):
            issues.append(f"invalid_tensor_meta:{name}")
            continue
        offsets = meta.get("data_offsets")
        if (
            not isinstance(offsets, list)
            or len(offsets) != 2
            or not all(isinstance(v, int) for v in offsets)
            or offsets[0] < 0
            or offsets[1] < offsets[0]
            or offsets[1] > max(0, data_region_size)
        ):
            issues.append(f"tensor_offset_out_of_bounds:{name}")
            continue
        if not meta.get("dtype") or not isinstance(meta.get("shape"), list):
            issues.append(f"tensor_shape_or_dtype_missing:{name}")
            continue
        tensor_count += 1
        if "lora_A" in name:
            has_lora_a = True
        if "lora_B" in name:
            has_lora_b = True

    if tensor_count == 0:
        issues.append("safetensors_zero_tensors")
    if not (has_lora_a and has_lora_b):
        issues.append("missing_lora_A_or_lora_B_tensors")

    digest = sha256_hash.hexdigest()
    if expected_sha256 and digest != expected_sha256:
        issues.append(f"sha256_mismatch:{digest}!={expected_sha256}")

    return {
        "valid": len(issues) == 0,
        "path": str(root),
        "base_model_name_or_path": base,
        "peft_type": cfg.get("peft_type"),
        "lora_r": cfg.get("r"),
        "lora_alpha": cfg.get("lora_alpha"),
        "target_modules": list(cfg.get("target_modules") or []),
        "weights_bytes": raw_size,
        "sha256": digest,
        "tensor_count": tensor_count,
        "has_lora_a_and_b": has_lora_a and has_lora_b,
        "issues": issues,
    }


def _prompt_messages(record: Dict[str, Any]) -> List[Dict[str, str]]:
    return [
        {"role": "system", "content": SYSTEM},
        {"role": "user", "content": record["user"]},
    ]


def run_qlora_training(
    config: Optional[QLoRATrainingConfig] = None,
    output_dir: str | Path = "models/adapters/qlora_contract_v1",
    *,
    workspace_root: Optional[Path] = None,
) -> Dict[str, Any]:
    """Run reproducible QLoRA training if hardware, packages, and base model exist.

    When prerequisites are missing, writes ``training_preflight.json`` and
    returns ``trained=False`` with explicit blockers rather than fabricating
    results or silently downloading/substituting another model.
    """
    cfg = config or QLoRATrainingConfig()
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    env = inspect_training_environment(cfg, workspace_root=workspace_root)

    if not env["ready_to_train"]:
        report = {
            "trained": False,
            "status": "blocked",
            "config": cfg.to_dict(),
            "blockers": env["blockers"],
            "hard_blockers": env["hard_blockers"],
            "environment": env,
        }
        (out / "training_preflight.json").write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        return report

    import torch  # type: ignore[import-not-found]
    from peft import LoraConfig, get_peft_model, prepare_model_for_kbit_training  # type: ignore[import-not-found]
    from transformers import (  # type: ignore[import-not-found]
        AutoModelForCausalLM,
        AutoTokenizer,
        BitsAndBytesConfig,
        Trainer,
        TrainingArguments,
    )

    t0 = time.time()
    dataset_export = export_dataset_artifacts(
        Path(workspace_root or Path(__file__).resolve().parent.parent) / "data" / "datasets" / "qlora_contract_v1",
        seed=cfg.seed,
        workspace_root=workspace_root,
    )
    splits = build_contract_splits(seed=cfg.seed)
    train_rows = splits["train"]
    val_rows = splits["validation"]

    torch.manual_seed(cfg.seed)
    tok = AutoTokenizer.from_pretrained(cfg.tokenizer_id, local_files_only=True)
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    tok.padding_side = "right"

    compute_dtype = torch.float16 if cfg.compute_dtype == "float16" else torch.bfloat16
    bnb = BitsAndBytesConfig(
        load_in_4bit=True,
        bnb_4bit_quant_type=cfg.quant_type,
        bnb_4bit_compute_dtype=compute_dtype,
        bnb_4bit_use_double_quant=cfg.use_double_quant,
    )
    model = AutoModelForCausalLM.from_pretrained(
        cfg.base_model_id,
        quantization_config=bnb,
        device_map="auto",
        torch_dtype=compute_dtype,
        local_files_only=True,
    )
    model.config.use_cache = False
    model = prepare_model_for_kbit_training(model, use_gradient_checkpointing=True)
    model.enable_input_require_grads()
    lcfg = LoraConfig(
        r=cfg.lora_r,
        lora_alpha=cfg.lora_alpha,
        lora_dropout=cfg.lora_dropout,
        bias=cfg.bias,
        task_type="CAUSAL_LM",
        target_modules=list(cfg.target_modules),
    )
    model = get_peft_model(model, lcfg)

    def encode(ex: Dict[str, Any]) -> Dict[str, List[int]]:
        prompt = tok.apply_chat_template(
            _prompt_messages(ex), tokenize=False, add_generation_prompt=True
        )
        p_ids = tok(prompt, add_special_tokens=False)["input_ids"]
        t_ids = tok(
            json.dumps(ex["target"], ensure_ascii=False) + "<|im_end|>",
            add_special_tokens=False,
        )["input_ids"]
        f_ids = p_ids + t_ids
        if len(f_ids) > cfg.max_seq_length:
            raise ValueError(
                f"example exceeds max_seq_length ({len(f_ids)} > {cfg.max_seq_length})"
            )
        labels = [-100] * len(p_ids) + t_ids
        return {"input_ids": f_ids, "labels": labels}

    def collate(batch: List[Dict[str, List[int]]]) -> Dict[str, Any]:
        mx = max(len(b["input_ids"]) for b in batch)
        ii, ll, am = [], [], []
        for b in batch:
            pad = mx - len(b["input_ids"])
            ii.append(b["input_ids"] + [tok.pad_token_id] * pad)
            ll.append(b["labels"] + [-100] * pad)
            am.append([1] * len(b["input_ids"]) + [0] * pad)
        return {
            "input_ids": torch.tensor(ii, dtype=torch.long),
            "labels": torch.tensor(ll, dtype=torch.long),
            "attention_mask": torch.tensor(am, dtype=torch.long),
        }

    enc_train = [encode(x) for x in train_rows]
    enc_val = [encode(x) for x in val_rows]

    args = TrainingArguments(
        output_dir=str(out / "checkpoints"),
        per_device_train_batch_size=cfg.per_device_train_batch_size,
        gradient_accumulation_steps=cfg.gradient_accumulation_steps,
        num_train_epochs=cfg.num_train_epochs,
        learning_rate=cfg.learning_rate,
        lr_scheduler_type=cfg.lr_scheduler_type,
        warmup_ratio=cfg.warmup_ratio,
        logging_steps=5,
        eval_strategy="epoch",
        save_strategy="epoch",
        save_only_model=True,
        fp16=(cfg.compute_dtype == "float16"),
        report_to=[],
        seed=cfg.seed,
        optim=cfg.optim,
        remove_unused_columns=False,
        label_names=["labels"],
        dataloader_pin_memory=False,
        dataloader_num_workers=0,
        gradient_checkpointing=True,
        gradient_checkpointing_kwargs={"use_reentrant": False},
    )
    trainer = Trainer(
        model=model,
        args=args,
        train_dataset=enc_train,
        eval_dataset=enc_val,
        data_collator=collate,
    )
    trainer.train()
    duration_s = round(time.time() - t0, 2)

    adapter_dir = out / "qlora_adapter"
    model.save_pretrained(str(adapter_dir))
    tok.save_pretrained(str(adapter_dir))

    log_path = out / "training_log.jsonl"
    with log_path.open("w", encoding="utf-8") as fh:
        for row in trainer.state.log_history:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")

    verification = verify_adapter_artifact(adapter_dir, expected_base_model=cfg.base_model_id)
    metadata = {
        "trained": True,
        "status": "completed",
        "config": cfg.to_dict(),
        "duration_seconds": duration_s,
        "dataset_hashes": dataset_export["manifest"]["content_hash"],
        "train_examples": len(train_rows),
        "validation_examples": len(val_rows),
        "heldout_test_examples": len(splits["test"]),
        "gpu": env["gpu"],
        "adapter_verification": verification,
        "license": {
            "base_model": cfg.base_model_id,
            "base_model_license": cfg.base_model_license,
            "training_data": "Project-authored synthetic contract data (AI Look team)",
        },
    }
    (out / "adapter_metadata.json").write_text(
        json.dumps(metadata, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return metadata


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="AI Look QLoRA contract-explainer pipeline")
    parser.add_argument("--export-dataset", action="store_true", help="Export JSONL splits and manifest")
    parser.add_argument("--dataset-dir", default="data/datasets/qlora_contract_v1")
    parser.add_argument("--manifest-path", default="docs/qlora-dataset-manifest.json")
    parser.add_argument("--preflight", action="store_true", help="Inspect training environment and blockers")
    parser.add_argument("--train", action="store_true", help="Run QLoRA training if environment is ready")
    parser.add_argument("--output-dir", default="models/adapters/qlora_contract_v1")
    parser.add_argument("--verify-adapter", default=None, help="Verify an existing PEFT adapter directory")
    args = parser.parse_args(argv)

    root = Path(__file__).resolve().parent.parent
    result: Dict[str, Any] = {}
    if args.export_dataset:
        exported = export_dataset_artifacts(
            root / args.dataset_dir,
            manifest_path=root / args.manifest_path,
            workspace_root=root,
        )
        result["dataset_export"] = {
            "output_dir": exported["output_dir"],
            "manifest_path": str(root / args.manifest_path),
            "files": exported["files"],
            "example_count": exported["manifest"]["example_count"],
        }
    if args.preflight:
        result["preflight"] = inspect_training_environment(workspace_root=root)
    if args.verify_adapter:
        result["adapter_verification"] = verify_adapter_artifact(args.verify_adapter)
    if args.train:
        result["training"] = run_qlora_training(
            output_dir=root / args.output_dir,
            workspace_root=root,
        )
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
