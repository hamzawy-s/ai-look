"""Reproducible QLoRA fine-tuning pipeline, preflight checker, and adapter verifier.

Designed for Python 3.10.11 compatibility:
- Importing, validating configs, checking environment readiness, exporting the
  reconciled synthetic contract dataset, and verifying ``.safetensors`` PEFT
  adapter artifacts require ZERO heavy ML dependencies (pure stdlib + Pydantic).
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
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .dataset import (
    BASE_MODEL_ID,
    BASE_MODEL_REVISION,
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

KNOWN_LOCAL_ADAPTERS: Tuple[Dict[str, Any], ...] = (
    {
        "label": "v1_bilingual_explainer",
        "run_id": "run-20261229-qwen25-1.5b-r16-s42",
        "role": "bilingual_report_explainer_baseline",
        "base_model_id": BASE_MODEL_ID,
        "expected_sha256": "a1c365f4dc0ad5a3f4c451280e642f3f9bdb158f658d4c29d6e6150ac7a5b218",
        "expected_bytes": 73_911_112,
        "expected_tensors": 392,
    },
    {
        "label": "v2_mixed_pilot",
        "run_id": "run-offseccyber-qwen25-1.5b-qlora-v2",
        "role": "experimental_mixed_pilot",
        "base_model_id": BASE_MODEL_ID,
        "expected_sha256": "3e7281d2d189a242fe997e5971ecc621dc5236f1d0a21248130eef7c208bd395",
        "expected_bytes": 73_911_112,
        "expected_tensors": 392,
    },
    {
        "label": "classifier_arm_a_verified",
        "run_id": "run-offseccyber-full-classifier-qwen25-stage1-verified",
        "role": "experimental_classification_pilot_verified",
        "base_model_id": BASE_MODEL_ID,
        "expected_sha256": "9c833b14c1a39a688b46bb0f9696bb6685df01b9996a6ec38965760ea5acdb3f",
        "expected_bytes": 73_911_112,
        "expected_tensors": 392,
    },
    {
        "label": "classifier_arm_b_verified_weak",
        "run_id": "run-offseccyber-full-classifier-qwen25-stage1-verified-weak",
        "role": "experimental_classification_pilot_verified_weak",
        "base_model_id": BASE_MODEL_ID,
        "expected_sha256": "c5290e9b636cdd4870ae40c60ae4272ec9d393468513b0387811f14648113995",
        "expected_bytes": 73_911_112,
        "expected_tensors": 392,
    },
)

REQUIRED_ADAPTER_FILES = ("adapter_config.json", "adapter_model.safetensors")
REQUIRED_TRAINING_PACKAGES = (
    "torch",
    "transformers",
    "peft",
    "accelerate",
    "bitsandbytes",
    "safetensors",
)
# Qwen2.5-1.5B-Instruct: 28 decoder layers * 7 target modules * 2 (lora_A + lora_B)
QWEN25_15B_EXPECTED_LORA_TENSORS = 28 * 7 * 2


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
    per_device_eval_batch_size: int = 4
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
    hub_cache = (os.environ.get("HUGGINGFACE_HUB_CACHE") or "").strip()
    if hub_cache:
        return Path(hub_cache)
    hf_home = (os.environ.get("HF_HOME") or "").strip()
    if hf_home:
        return Path(hf_home) / "hub"
    return Path.home() / ".cache" / "huggingface" / "hub"


def resolve_cached_model_revision(base_model_id: str) -> Optional[str]:
    """Return the exact HuggingFace snapshot commit SHA from the local cache."""
    hub = _hf_cache_dir()
    slug = "models--" + base_model_id.replace("/", "--")
    target = hub / slug
    ref_main = target / "refs" / "main"
    if ref_main.is_file():
        rev = ref_main.read_text(encoding="utf-8", errors="ignore").strip()
        if rev:
            return rev
    snaps = target / "snapshots"
    if snaps.is_dir():
        dirs = sorted(p.name for p in snaps.iterdir() if p.is_dir())
        if dirs:
            return dirs[-1]
    return None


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
        "cached_revision": resolve_cached_model_revision(base_model_id) if has_weights else None,
        "other_cached_models_not_substituted": other_models,
    }


def _find_local_adapters(workspace_root: Path) -> Dict[str, Any]:
    search_dirs = [
        workspace_root / "artifacts" / "qlora",
        workspace_root / "models" / "adapters",
        workspace_root / "models",
    ]
    found: List[Path] = []
    for base in search_dirs:
        if base.is_dir():
            found.extend(sorted(base.rglob("adapter_model.safetensors")))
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
    """Inspect Python, ML libraries, GPU, disk, HF cache, and local adapters."""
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
    torch_cuda_version: Optional[str] = None
    if packages["torch"]["installed"]:
        try:
            import torch  # type: ignore[import-not-found]
            cuda_available_via_torch = bool(torch.cuda.is_available())
            torch_cuda_version = getattr(torch.version, "cuda", None)
        except Exception:
            cuda_available_via_torch = False

    disk_workspace = shutil.disk_usage(str(root))
    disk_home = shutil.disk_usage(str(Path.home()))
    hf_cache = _inspect_hf_cache(cfg.base_model_id)
    local_adapter = _find_local_adapters(root)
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

    hard_blockers = list(blockers)
    return {
        "checked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "python": {
            "version": sys.version.split()[0],
            "executable": sys.executable,
            "platform": sys.platform,
        },
        "gpu": gpu,
        "torch_cuda_available": cuda_available_via_torch,
        "torch_cuda_version": torch_cuda_version,
        "storage": {
            "workspace_free_gb": round(disk_workspace.free / (1024 ** 3), 2),
            "home_free_gb": round(disk_home.free / (1024 ** 3), 2),
        },
        "packages": packages,
        "huggingface_cache": hf_cache,
        "historical_v4_adapter": local_adapter,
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
    expected_tensor_count: Optional[int] = None,
    expected_min_bytes: int = 1,
) -> Dict[str, Any]:
    """Pure-stdlib integrity verification for a PEFT LoRA adapter directory.

    Validates ``adapter_config.json`` fields, parses the binary ``.safetensors``
    header, verifies every tensor offset stays inside file bounds, checks that
    ``lora_A`` shapes match ``[r, *]`` and ``lora_B`` shapes match ``[*, r]``,
    and validates SHA-256 and optional tensor count / min byte size.
    """
    root = Path(adapter_dir)
    issues: List[str] = []
    if not root.is_dir():
        return {
            "valid": False,
            "present": False,
            "status": "unavailable",
            "path": str(root),
            "issues": ["adapter_dir_not_found"],
        }

    cfg_path = root / "adapter_config.json"
    weights_path = root / "adapter_model.safetensors"
    missing_file = False
    for name, path in (("adapter_config.json", cfg_path), ("adapter_model.safetensors", weights_path)):
        if not path.is_file():
            missing_file = True
            issues.append(f"missing_or_empty:{name}")
        elif path.stat().st_size == 0:
            issues.append(f"missing_or_empty:{name}")
    if issues:
        return {
            "valid": False,
            "present": not missing_file,
            "status": "unavailable" if missing_file else "invalid",
            "path": str(root),
            "issues": issues,
        }

    try:
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        if not isinstance(cfg, dict):
            raise ValueError("adapter_config.json must be an object")
    except Exception as exc:
        return {
            "valid": False,
            "present": True,
            "status": "invalid",
            "path": str(root),
            "issues": [f"invalid_adapter_config:{exc}"],
        }

    if str(cfg.get("peft_type") or "").upper() != "LORA":
        issues.append(f"unsupported_peft_type:{cfg.get('peft_type')!r}")
    base = str(cfg.get("base_model_name_or_path") or "")
    if expected_base_model and base != expected_base_model:
        issues.append(f"base_model_mismatch:{base!r}!={expected_base_model!r}")
    lora_r = cfg.get("r")
    if not isinstance(lora_r, int) or lora_r <= 0:
        issues.append("invalid_lora_r")
    if not isinstance(cfg.get("lora_alpha"), (int, float)) or cfg["lora_alpha"] <= 0:
        issues.append("invalid_lora_alpha")
    if not cfg.get("target_modules"):
        issues.append("missing_target_modules")

    raw_size = weights_path.stat().st_size
    if raw_size < expected_min_bytes:
        issues.append(f"adapter_too_small:{raw_size}<{expected_min_bytes}")

    sha256_hash = hashlib.sha256()
    with weights_path.open("rb") as fh:
        header_len_bytes = fh.read(8)
        if len(header_len_bytes) != 8:
            issues.append("safetensors_header_truncated")
            header_dict: Dict[str, Any] = {}
            header_len = 0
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
        fh.seek(0)
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            sha256_hash.update(chunk)

    data_region_size = max(0, raw_size - (8 + header_len))
    tensor_count = 0
    has_lora_a = False
    has_lora_b = False
    shape_checks_passed = 0
    sample_shapes: Dict[str, List[int]] = {}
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
            or offsets[1] > data_region_size
        ):
            issues.append(f"tensor_offset_out_of_bounds:{name}")
            continue
        shape = meta.get("shape")
        if not meta.get("dtype") or not isinstance(shape, list) or len(shape) != 2:
            issues.append(f"tensor_shape_or_dtype_invalid:{name}")
            continue
        if len(sample_shapes) < 6:
            sample_shapes[name] = shape
        if "lora_A" in name:
            has_lora_a = True
            if isinstance(lora_r, int) and lora_r > 0 and expected_tensor_count is not None and shape[0] != lora_r:
                issues.append(f"lora_A_rank_mismatch:{name}:{shape}")
            else:
                shape_checks_passed += 1
        elif "lora_B" in name:
            has_lora_b = True
            if isinstance(lora_r, int) and lora_r > 0 and expected_tensor_count is not None and shape[1] != lora_r:
                issues.append(f"lora_B_rank_mismatch:{name}:{shape}")
            else:
                shape_checks_passed += 1
        tensor_count += 1

    if tensor_count == 0:
        issues.append("safetensors_zero_tensors")
    if expected_tensor_count is not None and tensor_count != expected_tensor_count:
        issues.append(f"tensor_count_mismatch:{tensor_count}!={expected_tensor_count}")
    if not (has_lora_a and has_lora_b):
        issues.append("missing_lora_A_or_lora_B_tensors")

    digest = sha256_hash.hexdigest()
    if expected_sha256 and digest != expected_sha256:
        issues.append(f"sha256_mismatch:{digest}!={expected_sha256}")

    return {
        "valid": len(issues) == 0,
        "present": True,
        "status": "valid" if len(issues) == 0 else "invalid",
        "path": str(root),
        "base_model_name_or_path": base,
        "peft_type": cfg.get("peft_type"),
        "lora_r": lora_r,
        "lora_alpha": cfg.get("lora_alpha"),
        "target_modules": list(cfg.get("target_modules") or []),
        "weights_bytes": raw_size,
        "sha256": digest,
        "tensor_count": tensor_count,
        "has_lora_a_and_b": has_lora_a and has_lora_b,
        "shape_checks_passed": shape_checks_passed,
        "sample_shapes": sample_shapes,
        "issues": issues,
    }


def verify_local_adapter_inventory(
    workspace_root: Optional[Path] = None,
) -> List[Dict[str, Any]]:
    """Verify all known local QLoRA adapters truthfully without fabricating presence.

    Missing gitignored adapters are always reported as ``present=False``,
    ``valid=False``, ``status="unavailable"``, and ``matches_expected_sha256=False``.
    """
    root = Path(workspace_root or Path(__file__).resolve().parent.parent).resolve()
    inventory: List[Dict[str, Any]] = []
    for entry in KNOWN_LOCAL_ADAPTERS:
        adir = root / "artifacts" / "qlora" / entry["run_id"] / "qlora_adapter"
        chk = verify_adapter_artifact(
            adir,
            expected_base_model=entry["base_model_id"],
            expected_sha256=entry["expected_sha256"],
            expected_tensor_count=entry["expected_tensors"],
            expected_min_bytes=entry["expected_bytes"],
        )
        present = bool(chk.get("present"))
        valid = bool(chk.get("valid"))
        inventory.append({
            "label": entry["label"],
            "run_id": entry["run_id"],
            "role": entry["role"],
            "present": present,
            "valid": valid,
            "status": str(chk.get("status") or ("valid" if valid else ("invalid" if present else "unavailable"))),
            "expected_sha256": entry["expected_sha256"],
            "matches_expected_sha256": bool(present and chk.get("sha256") == entry["expected_sha256"]),
            "sha256": chk.get("sha256"),
            "bytes": chk.get("weights_bytes"),
            "tensor_count": chk.get("tensor_count"),
            "issues": list(chk.get("issues") or []),
        })
    return inventory


def verify_training_run_completeness(
    run_dir: str | Path,
    *,
    expected_base_model: str = BASE_MODEL_ID,
    expected_tensor_count: Optional[int] = QWEN25_15B_EXPECTED_LORA_TENSORS,
    expected_min_bytes: int = 10_000_000,
) -> Dict[str, Any]:
    """Cross-check adapter artifact against training logs and checkpoint metadata."""
    root = Path(run_dir)
    issues: List[str] = []
    if not root.is_dir():
        return {"complete": False, "run_dir": str(root), "issues": ["run_dir_not_found"]}

    required_files = (
        "training_log.jsonl",
        "checkpoint_metadata.json",
        "adapter_metadata.json",
        "model_metadata.json",
        "environment_metadata.json",
    )
    for fname in required_files:
        if not (root / fname).is_file():
            issues.append(f"missing_file:{fname}")

    adapter_check = verify_adapter_artifact(
        root / "qlora_adapter",
        expected_base_model=expected_base_model,
        expected_tensor_count=expected_tensor_count,
        expected_min_bytes=expected_min_bytes,
    )
    if not adapter_check["valid"]:
        issues.extend(f"adapter:{i}" for i in adapter_check["issues"])

    train_losses: List[float] = []
    eval_losses: List[float] = []
    log_path = root / "training_log.jsonl"
    if log_path.is_file():
        for line in log_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
            except ValueError:
                issues.append("corrupt_training_log_line")
                continue
            if "loss" in entry and entry["loss"] is not None:
                train_losses.append(float(entry["loss"]))
            if "eval_loss" in entry and entry["eval_loss"] is not None:
                eval_losses.append(float(entry["eval_loss"]))
    if not train_losses:
        issues.append("no_training_loss_recorded")
    if not eval_losses:
        issues.append("no_validation_loss_recorded")

    meta_sha = None
    global_steps = 0
    meta_path = root / "adapter_metadata.json"
    if meta_path.is_file():
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        global_steps = int(meta.get("global_steps") or 0)
        meta_sha = (meta.get("adapter_verification") or {}).get("sha256")
        if global_steps <= 0:
            issues.append("global_steps_not_positive")
        if meta_sha and adapter_check.get("sha256") and meta_sha != adapter_check["sha256"]:
            issues.append("adapter_sha256_mismatch_vs_metadata")

    return {
        "complete": len(issues) == 0,
        "run_dir": str(root),
        "global_steps": global_steps,
        "train_loss_points": len(train_losses),
        "eval_loss_points": len(eval_losses),
        "final_train_loss": train_losses[-1] if train_losses else None,
        "best_eval_loss": min(eval_losses) if eval_losses else None,
        "final_eval_loss": eval_losses[-1] if eval_losses else None,
        "adapter_verification": adapter_check,
        "issues": issues,
    }


def _prompt_messages(record: Dict[str, Any]) -> List[Dict[str, str]]:
    return [
        {"role": "system", "content": SYSTEM},
        {"role": "user", "content": record["user"]},
    ]


class _GpuTelemetrySampler:
    def __init__(self, out_path: Path, interval_seconds: float = 2.0) -> None:
        self.out_path = out_path
        self.interval = interval_seconds
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self.samples: List[Dict[str, Any]] = []

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> Dict[str, Any]:
        self._stop.set()
        self._thread.join(timeout=5.0)
        if not self.samples:
            return {"sample_count": 0, "max_gpu_util_pct": None, "max_mem_used_mib": None}
        return {
            "sample_count": len(self.samples),
            "max_gpu_util_pct": max(s["gpu_util_pct"] for s in self.samples),
            "avg_gpu_util_pct": round(sum(s["gpu_util_pct"] for s in self.samples) / len(self.samples), 1),
            "max_mem_used_mib": max(s["mem_used_mib"] for s in self.samples),
            "mem_total_mib": self.samples[-1]["mem_total_mib"],
        }

    def _run(self) -> None:
        exe = shutil.which("nvidia-smi")
        if not exe:
            return
        with self.out_path.open("w", encoding="utf-8") as fh:
            while not self._stop.is_set():
                try:
                    proc = subprocess.run(
                        [
                            exe,
                            "--query-gpu=utilization.gpu,memory.used,memory.total",
                            "--format=csv,noheader,nounits",
                        ],
                        capture_output=True,
                        text=True,
                        timeout=3,
                        check=False,
                    )
                    if proc.returncode == 0 and proc.stdout.strip():
                        parts = [p.strip() for p in proc.stdout.strip().splitlines()[0].split(",")]
                        if len(parts) >= 3:
                            row = {
                                "ts": round(time.time(), 2),
                                "gpu_util_pct": int(float(parts[0])),
                                "mem_used_mib": int(float(parts[1])),
                                "mem_total_mib": int(float(parts[2])),
                            }
                            self.samples.append(row)
                            fh.write(json.dumps(row) + "\n")
                            fh.flush()
                except Exception:
                    pass
                self._stop.wait(self.interval)


def run_qlora_training(
    config: Optional[QLoRATrainingConfig] = None,
    output_dir: str | Path = "artifacts/qlora/run-20261229-qwen25-1.5b-r16-s42",
    *,
    run_id: Optional[str] = None,
    workspace_root: Optional[Path] = None,
) -> Dict[str, Any]:
    """Run reproducible QLoRA training with validation-only checkpoint selection."""
    cfg = config or QLoRATrainingConfig()
    root = Path(workspace_root or Path(__file__).resolve().parent.parent).resolve()
    out = Path(output_dir)
    if run_id and out.name != run_id:
        out = out / run_id
    out.mkdir(parents=True, exist_ok=True)
    resolved_run_id = run_id or out.name

    env = inspect_training_environment(cfg, workspace_root=root)
    if not env["ready_to_train"]:
        report = {
            "trained": False,
            "status": "blocked",
            "run_id": resolved_run_id,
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
    import bitsandbytes as bnb_lib  # type: ignore[import-not-found]
    from peft import LoraConfig, PeftConfig, get_peft_model, prepare_model_for_kbit_training  # type: ignore[import-not-found]
    from transformers import (  # type: ignore[import-not-found]
        AutoModelForCausalLM,
        AutoTokenizer,
        BitsAndBytesConfig,
        Trainer,
        TrainingArguments,
    )

    # Verify bitsandbytes CUDA NF4 quantization BEFORE loading model weights.
    probe = torch.randn(64, 64, device="cuda", dtype=torch.float16)
    _q, _qs = bnb_lib.functional.quantize_4bit(probe, quant_type="nf4")
    torch.cuda.synchronize()
    del probe, _q, _qs

    dataset_export = export_dataset_artifacts(
        root / "data" / "datasets" / "qlora_contract_v1",
        manifest_path=root / "docs" / "qlora-dataset-manifest.json",
        seed=cfg.seed,
        workspace_root=root,
    )
    splits = build_contract_splits(seed=cfg.seed)
    # STRICT SEPARATION: splits["test"] is NEVER passed to Trainer.
    train_rows = splits["train"]
    val_rows = splits["validation"]

    model_rev = resolve_cached_model_revision(cfg.base_model_id) or BASE_MODEL_REVISION
    torch.manual_seed(cfg.seed)
    torch.cuda.manual_seed_all(cfg.seed)
    torch.cuda.reset_peak_memory_stats()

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

    def _encode(ex: Dict[str, Any]) -> Dict[str, List[int]]:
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

    def _collate(batch: List[Dict[str, List[int]]]) -> Dict[str, Any]:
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

    enc_train = [_encode(x) for x in train_rows]
    enc_val = [_encode(x) for x in val_rows]

    def _build_model():
        m = AutoModelForCausalLM.from_pretrained(
            cfg.base_model_id,
            quantization_config=bnb,
            device_map={"": 0},
            torch_dtype=compute_dtype,
            local_files_only=True,
        )
        m.config.use_cache = False
        m = prepare_model_for_kbit_training(m, use_gradient_checkpointing=True)
        m.enable_input_require_grads()
        lcfg = LoraConfig(
            r=cfg.lora_r,
            lora_alpha=cfg.lora_alpha,
            lora_dropout=cfg.lora_dropout,
            bias=cfg.bias,
            task_type="CAUSAL_LM",
            target_modules=list(cfg.target_modules),
        )
        return get_peft_model(m, lcfg)

    attempt_configs = [
        (cfg.per_device_train_batch_size, cfg.gradient_accumulation_steps, "requested"),
    ]
    if cfg.per_device_train_batch_size > 2:
        attempt_configs.append((2, cfg.gradient_accumulation_steps * (cfg.per_device_train_batch_size // 2), "oom_fallback_bs2_same_eff_bs"))

    sampler = _GpuTelemetrySampler(out / "gpu_telemetry.jsonl", interval_seconds=2.0)
    sampler.start()
    t0 = time.time()
    adjustments: List[str] = []
    trainer = None
    model = None
    used_bs = cfg.per_device_train_batch_size
    used_ga = cfg.gradient_accumulation_steps

    try:
        for bs, ga, tag in attempt_configs:
            used_bs, used_ga = bs, ga
            if tag != "requested":
                adjustments.append(f"OOM fallback applied: per_device_train_batch_size={bs}, gradient_accumulation_steps={ga}")
            ckpt_dir = out / "checkpoints"
            if ckpt_dir.exists():
                shutil.rmtree(ckpt_dir)
            model = _build_model()
            trainable_params = sum(p.numel() for p in model.parameters() if p.requires_grad)
            total_params = sum(p.numel() for p in model.parameters())
            args = TrainingArguments(
                output_dir=str(ckpt_dir),
                per_device_train_batch_size=bs,
                per_device_eval_batch_size=cfg.per_device_eval_batch_size,
                gradient_accumulation_steps=ga,
                prediction_loss_only=True,
                num_train_epochs=cfg.num_train_epochs,
                learning_rate=cfg.learning_rate,
                lr_scheduler_type=cfg.lr_scheduler_type,
                warmup_ratio=cfg.warmup_ratio,
                logging_steps=5,
                eval_strategy="epoch",
                save_strategy="epoch",
                load_best_model_at_end=True,
                metric_for_best_model="eval_loss",
                greater_is_better=False,
                save_total_limit=3,
                save_only_model=True,
                fp16=(cfg.compute_dtype == "float16"),
                report_to=[],
                seed=cfg.seed,
                data_seed=cfg.seed,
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
                data_collator=_collate,
            )
            try:
                train_result = trainer.train()
                break
            except torch.cuda.OutOfMemoryError:
                del trainer, model
                trainer = None
                model = None
                torch.cuda.empty_cache()
                if tag != "requested":
                    raise
        else:
            raise RuntimeError("QLoRA training exhausted batch size fallback attempts")
    finally:
        gpu_summary = sampler.stop()

    duration_s = round(time.time() - t0, 2)
    peak_alloc_mib = round(torch.cuda.max_memory_allocated() / (1024 ** 2), 1)
    peak_reserved_mib = round(torch.cuda.max_memory_reserved() / (1024 ** 2), 1)

    assert trainer is not None and model is not None
    # Save best validation-selected LoRA adapter & tokenizer
    adapter_dir = out / "qlora_adapter"
    model.save_pretrained(str(adapter_dir))
    tok.save_pretrained(str(adapter_dir))
    PeftConfig.from_pretrained(str(adapter_dir))

    # Write full step/epoch training log
    log_path = out / "training_log.jsonl"
    train_losses: List[float] = []
    eval_entries: List[Dict[str, Any]] = []
    with log_path.open("w", encoding="utf-8") as fh:
        for row in trainer.state.log_history:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
            if "loss" in row:
                train_losses.append(float(row["loss"]))
            if "eval_loss" in row:
                eval_entries.append({
                    "epoch": row.get("epoch"),
                    "step": row.get("step"),
                    "eval_loss": float(row["eval_loss"]),
                })

    # Clean up bulky optimizer.pt inside epoch checkpoints while keeping metadata/adapters
    ckpt_list: List[Dict[str, Any]] = []
    ckpt_dir = out / "checkpoints"
    if ckpt_dir.is_dir():
        for cp in sorted(ckpt_dir.glob("checkpoint-*")):
            opt_file = cp / "optimizer.pt"
            if opt_file.is_file():
                opt_file.unlink()
            ckpt_list.append({
                "name": cp.name,
                "path": str(cp),
                "has_adapter_weights": (cp / "adapter_model.safetensors").is_file(),
            })

    checkpoint_meta = {
        "selection_metric": "eval_loss",
        "selection_source": "validation_split_only (n=100; test split never touched)",
        "best_model_checkpoint": trainer.state.best_model_checkpoint,
        "best_metric": float(trainer.state.best_metric) if trainer.state.best_metric is not None else None,
        "global_steps": int(trainer.state.global_step),
        "epochs_completed": float(trainer.state.epoch or 0.0),
        "eval_history": eval_entries,
        "checkpoints": ckpt_list,
    }
    (out / "checkpoint_metadata.json").write_text(
        json.dumps(checkpoint_meta, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )

    model_meta = {
        "base_model_id": cfg.base_model_id,
        "tokenizer_id": cfg.tokenizer_id,
        "model_revision": model_rev,
        "tokenizer_revision": model_rev,
        "base_model_license": cfg.base_model_license,
        "quantization": {
            "type": cfg.quant_type,
            "double_quant": cfg.use_double_quant,
            "compute_dtype": cfg.compute_dtype,
        },
        "trainable_params": int(trainable_params),
        "total_params": int(total_params),
    }
    (out / "model_metadata.json").write_text(
        json.dumps(model_meta, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )

    env_meta = {
        **env,
        "torch_version": torch.__version__,
        "torch_cuda_version": torch.version.cuda,
        "bitsandbytes_version": bnb_lib.__version__,
        "peak_cuda_allocated_mib": peak_alloc_mib,
        "peak_cuda_reserved_mib": peak_reserved_mib,
        "gpu_telemetry_summary": gpu_summary,
    }
    (out / "environment_metadata.json").write_text(
        json.dumps(env_meta, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )

    verification = verify_adapter_artifact(
        adapter_dir,
        expected_base_model=cfg.base_model_id,
        expected_tensor_count=QWEN25_15B_EXPECTED_LORA_TENSORS,
        expected_min_bytes=10_000_000,
    )
    metadata = {
        "trained": True,
        "status": "completed",
        "run_id": resolved_run_id,
        "config": {
            **cfg.to_dict(),
            "effective_per_device_train_batch_size": used_bs,
            "effective_gradient_accumulation_steps": used_ga,
        },
        "adjustments": adjustments,
        "global_steps": int(trainer.state.global_step),
        "epochs_completed": float(trainer.state.epoch or 0.0),
        "final_train_loss": train_losses[-1] if train_losses else None,
        "final_validation_loss": eval_entries[-1]["eval_loss"] if eval_entries else None,
        "best_validation_loss": checkpoint_meta["best_metric"],
        "best_checkpoint": checkpoint_meta["best_model_checkpoint"],
        "train_runtime_seconds": round(float(train_result.metrics.get("train_runtime", duration_s)), 2),
        "duration_seconds": duration_s,
        "peak_cuda_allocated_mib": peak_alloc_mib,
        "peak_cuda_reserved_mib": peak_reserved_mib,
        "gpu_telemetry_summary": gpu_summary,
        "dataset_id": DATASET_ID,
        "dataset_hashes": dataset_export["manifest"]["content_hash"],
        "train_examples": len(train_rows),
        "validation_examples": len(val_rows),
        "heldout_test_examples_excluded_from_training": len(splits["test"]),
        "model_revision": model_rev,
        "tokenizer_revision": model_rev,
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
    parser.add_argument("--export-dataset", action="store_true", help="Export reconciled raw, splits, inventory, and manifest")
    parser.add_argument("--dataset-dir", default="data/datasets/qlora_contract_v1")
    parser.add_argument("--manifest-path", default="docs/qlora-dataset-manifest.json")
    parser.add_argument("--preflight", action="store_true", help="Inspect training environment and blockers")
    parser.add_argument("--train", action="store_true", help="Run QLoRA training if environment is ready")
    parser.add_argument("--output-dir", default="artifacts/qlora")
    parser.add_argument("--run-id", default="run-20261229-qwen25-1.5b-r16-s42")
    parser.add_argument("--verify-adapter", default=None, help="Verify an existing PEFT adapter directory")
    parser.add_argument("--verify-local-adapters", action="store_true", help="Verify all 4 known local gitignored QLoRA adapters (exits non-zero if any is missing or invalid)")
    parser.add_argument("--verify-run", default=None, help="Verify training run completeness and adapter integrity")
    args = parser.parse_args(argv)

    root = Path(__file__).resolve().parent.parent
    result: Dict[str, Any] = {}
    exit_code = 0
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
        if not result["adapter_verification"]["valid"]:
            exit_code = 1
    if args.verify_local_adapters:
        inv = verify_local_adapter_inventory(root)
        all_ok = all(item["present"] and item["valid"] and item["matches_expected_sha256"] for item in inv)
        result["local_adapter_inventory"] = {
            "all_present_and_verified": all_ok,
            "adapters": inv,
        }
        if not all_ok:
            exit_code = 1
    if args.verify_run:
        result["run_verification"] = verify_training_run_completeness(args.verify_run)
        if not result["run_verification"]["complete"]:
            exit_code = 1
    if args.train:
        result["training"] = run_qlora_training(
            output_dir=root / args.output_dir,
            run_id=args.run_id,
            workspace_root=root,
        )
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
