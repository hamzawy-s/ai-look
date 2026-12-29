"""Dedicated live GPU verification suite for AI Look's QLoRA model artifact.

Kept strictly separate from CPU-only CI ``tests/`` so GitHub Actions never
downloads weights or requires a GPU. Run inside ``D:\\AI Look\\.venv-qlora``:

    .venv-qlora\\Scripts\\python.exe -m pytest gpu_tests/test_qlora_live_gpu.py -v
"""
from __future__ import annotations

import json
import os
import re
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import httpx
import pytest
import uvicorn

from ai_intelligence.dataset import BASE_MODEL_ID, SYSTEM, build_contract_splits
from ai_intelligence.local_qlora_server import LocalQLoRABackend, create_qlora_server_app
from ai_intelligence.qlora_pipeline import (
    QWEN25_15B_EXPECTED_LORA_TENSORS,
    verify_adapter_artifact,
    verify_training_run_completeness,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_RUN_ID = os.environ.get("AI_LOOK_QLORA_TEST_RUN_ID", "run-20261229-qwen25-1.5b-r16-s42")
RUN_DIR = REPO_ROOT / "artifacts" / "qlora" / DEFAULT_RUN_ID
ADAPTER_DIR = RUN_DIR / "qlora_adapter"
CSRF = {"X-AILook-Client": "web-console"}


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_training_run_completeness_and_adapter_integrity():
    check = verify_training_run_completeness(
        RUN_DIR,
        expected_base_model=BASE_MODEL_ID,
        expected_tensor_count=QWEN25_15B_EXPECTED_LORA_TENSORS,
        expected_min_bytes=10_000_000,
    )
    assert check["complete"] is True, f"Training run incomplete: {check['issues']}"
    assert check["global_steps"] > 0
    assert check["train_loss_points"] > 0
    assert check["eval_loss_points"] >= 1
    assert check["adapter_verification"]["tensor_count"] == QWEN25_15B_EXPECTED_LORA_TENSORS
    assert check["adapter_verification"]["has_lora_a_and_b"] is True


def test_base_and_finetuned_model_load_and_direct_inference():
    import torch
    from peft import PeftModel
    from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig

    assert torch.cuda.is_available()
    tok = AutoTokenizer.from_pretrained(BASE_MODEL_ID, local_files_only=True)
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    bnb = BitsAndBytesConfig(
        load_in_4bit=True,
        bnb_4bit_quant_type="nf4",
        bnb_4bit_compute_dtype=torch.float16,
        bnb_4bit_use_double_quant=True,
    )
    base = AutoModelForCausalLM.from_pretrained(
        BASE_MODEL_ID,
        quantization_config=bnb,
        device_map={"": 0},
        torch_dtype=torch.float16,
        local_files_only=True,
    )
    model = PeftModel.from_pretrained(base, str(ADAPTER_DIR))
    model.eval()
    device = next(model.parameters()).device

    test_records = build_contract_splits()["test"]
    sample_en = next(r for r in test_records if r["lang"] == "en" and r["status"] == "CONFIRMED")
    sample_ar_cand = next(r for r in test_records if r["lang"] == "ar" and r["status"] == "CANDIDATE")

    for rec in (sample_en, sample_ar_cand):
        prompt = tok.apply_chat_template(
            [{"role": "system", "content": SYSTEM}, {"role": "user", "content": rec["user"]}],
            tokenize=False,
            add_generation_prompt=True,
        )
        enc = tok(prompt, return_tensors="pt", add_special_tokens=False)
        with torch.no_grad():
            out = model.generate(
                input_ids=enc["input_ids"].to(device),
                attention_mask=enc["attention_mask"].to(device),
                max_new_tokens=220,
                do_sample=False,
                eos_token_id=tok.eos_token_id,
                pad_token_id=tok.pad_token_id,
                use_cache=True,
            )
        text = tok.decode(out[0][enc["input_ids"].shape[1]:], skip_special_tokens=True)
        m = re.search(r"\{.*\}", text.strip(), re.S)
        assert m is not None, f"Model output not JSON: {text!r}"
        obj = json.loads(m.group(0))
        assert obj["status"] == rec["target"]["status"]
        assert obj["severity"] == rec["target"]["severity"]
        assert obj["cwe"] == rec["target"]["cwe"]
        assert obj["abstain"] is rec["target"]["abstain"]
        if rec["lang"] == "ar":
            assert any("\u0600" <= ch <= "\u06ff" for ch in obj["explanation"] + obj["remediation"])

    del model, base
    torch.cuda.empty_cache()


def test_live_serving_end_to_end_and_fallback(tmp_path: Path):
    """Test real LocalQLoRABackend HTTP server + cross-process primary FastAPI E2E."""
    av = verify_adapter_artifact(ADAPTER_DIR, expected_base_model=BASE_MODEL_ID)
    assert av["valid"] is True

    backend = LocalQLoRABackend(adapter_dir=ADAPTER_DIR)
    srv_app = create_qlora_server_app(backend, preload=True)
    port = _free_port()
    config = uvicorn.Config(srv_app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    base_url = f"http://127.0.0.1:{port}/v1"
    deadline = time.time() + 15.0
    while time.time() < deadline:
        try:
            r = httpx.get(f"http://127.0.0.1:{port}/health", timeout=1.0)
            if r.status_code == 200:
                break
        except Exception:
            time.sleep(0.2)
    else:
        pytest.fail("LocalQLoRA server failed to start")

    # Select primary .venv Python (has FastAPI + Playwright deps) for the E2E client
    primary_py = REPO_ROOT / ".venv" / "Scripts" / "python.exe"
    if not primary_py.is_file():
        primary_py = REPO_ROOT / ".venv" / "bin" / "python"
    if not primary_py.is_file():
        primary_py = Path(sys.executable)

    e2e_script = """
import asyncio, json, os, sys
from pathlib import Path
import httpx
from api.app import create_app
from core_engine import DatabaseManager, Finding, FindingStatus, ObservationStatus, Severity

async def main():
    mode = sys.argv[1]
    tmp_dir = Path(sys.argv[2])
    db_path = str(tmp_dir / "gpu_e2e.db")
    CSRF = {"X-AILook-Client": "web-console"}
    if mode == "live":
        db = DatabaseManager(db_path)
        await db.connect()
        try:
            finding = Finding(
                id="f-gpu-1",
                fingerprint="fp-gpu-1",
                type="SQL_INJECTION",
                target="http://127.0.0.1/search",
                parameter="q",
                method="GET",
                severity=Severity.HIGH,
                confidence=0.95,
                status=FindingStatus.CONFIRMED,
                observation_status=ObservationStatus.PRESENT,
                cwe_id="CWE-89",
                source="LIVE_GPU_TEST",
                evidence=["GET /search?q=' OR '1'='1 returned extra rows"],
                remediation="Use parameterized queries.",
            )
            await db.save_scan("proj-gpu", "scan-gpu-1", "2026-12-29T01:00:00Z", [finding])
        finally:
            await db.close()

    app = create_app(db_path=db_path, workspace_root=tmp_dir, serve_frontend=False, allow_test_host=True)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8420") as client:
            if mode == "live":
                hp = await client.get("/api/v1/ai/serving/health?probe=true")
                assert hp.status_code == 200, hp.text
                hdata = hp.json()
                assert hdata["qlora"]["ready"] is True, hdata
                assert hdata["qlora"]["model_served"] is True, hdata

                r_en = await client.post(
                    "/api/v1/reports/generate",
                    headers=CSRF,
                    json={"project_id": "proj-gpu", "language": "en", "audience": "technical", "preset": "balanced"},
                )
                assert r_en.status_code == 200, r_en.text
                en = r_en.json()
                assert en["llm_used"] is True, en
                assert en["provenance"]["provider"] == "qlora-qwen25-1.5b", en["provenance"]
                assert en["provenance"]["trace_id"], en["provenance"]
                s_en = en["report"]["finding_summaries"][0]
                assert (s_en["status"], s_en["severity"], s_en["cwe_id"]) == ("CONFIRMED", "HIGH", "CWE-89"), s_en

                r_ar = await client.post(
                    "/api/v1/reports/generate",
                    headers=CSRF,
                    json={"project_id": "proj-gpu", "language": "ar", "audience": "technical", "preset": "balanced"},
                )
                assert r_ar.status_code == 200, r_ar.text
                ar = r_ar.json()
                assert ar["llm_used"] is True, ar
                assert ar["provenance"]["provider"] == "qlora-qwen25-1.5b", ar["provenance"]
                s_ar = ar["report"]["finding_summaries"][0]
                blob = s_ar["explanation"] + " " + " ".join(s_ar["remediation_steps"])
                assert any("\\u0600" <= ch <= "\\u06ff" for ch in blob), blob
                print(json.dumps({"mode": "live", "en_provider": en["provenance"]["provider"], "ar_provider": ar["provenance"]["provider"], "trace_id": en["provenance"]["trace_id"]}))
            else:
                r_down = await client.post(
                    "/api/v1/reports/generate",
                    headers=CSRF,
                    json={"project_id": "proj-gpu", "language": "en", "audience": "technical", "preset": "balanced"},
                )
                assert r_down.status_code == 200, r_down.text
                down = r_down.json()
                assert down["llm_used"] is False, down
                assert down["generator"] == "deterministic-template-fallback", down
                assert "adapter_absent:" in str(down["fallback_reason"]), down
                print(json.dumps({"mode": "fallback", "fallback_reason": down["fallback_reason"]}))

asyncio.run(main())
"""

    child_env = dict(os.environ)
    child_env["AI_LOOK_QLORA_BASE_URL"] = base_url
    child_env["AI_LOOK_QLORA_ADAPTER_PATH"] = str(ADAPTER_DIR)
    child_env["AI_LOOK_QLORA_MODEL"] = "ai-look-qlora-qwen2.5-1.5b"
    child_env["AI_LOOK_QLORA_TIMEOUT_SECONDS"] = "60"
    child_env.pop("GROQ_API_KEY", None)

    try:
        # Direct HTTP contract check on the live QLoRA server
        h_resp = httpx.get(f"http://127.0.0.1:{port}/health", timeout=5.0)
        assert h_resp.status_code == 200
        assert h_resp.json()["adapter_sha256"] == av["sha256"]
        m_resp = httpx.get(f"{base_url}/models", timeout=5.0)
        assert m_resp.status_code == 200
        assert m_resp.json()["data"][0]["id"] == "ai-look-qlora-qwen2.5-1.5b"

        # 1-3. Cross-process FastAPI E2E against live QLoRA server (health?probe=true, EN, AR)
        live_proc = subprocess.run(
            [str(primary_py), "-c", e2e_script, "live", str(tmp_path)],
            cwd=str(REPO_ROOT),
            env=child_env,
            capture_output=True,
            text=True,
            timeout=180,
        )
        assert live_proc.returncode == 0, f"Live E2E failed:\nSTDOUT:{live_proc.stdout}\nSTDERR:{live_proc.stderr}"

        # 4. Stop server -> honest fallback to deterministic template
        server.should_exit = True
        thread.join(timeout=10.0)
        fb_proc = subprocess.run(
            [str(primary_py), "-c", e2e_script, "fallback", str(tmp_path)],
            cwd=str(REPO_ROOT),
            env=child_env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert fb_proc.returncode == 0, f"Fallback E2E failed:\nSTDOUT:{fb_proc.stdout}\nSTDERR:{fb_proc.stderr}"
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)
        import torch
        del backend, srv_app
        torch.cuda.empty_cache()


def test_v1_preserved_and_qlora_v2_completeness_and_inference():
    """Verify v1 adapter is untouched and QLoRA v2 runs valid OffsecCyber inference."""
    import hashlib
    import torch
    from peft import PeftModel
    from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig
    from ai_intelligence.qlora_v2 import V2_RUN_ID, build_osc_prompt_messages

    # 1. Existing v1 adapter preserved bit-for-bit
    v1_weights = ADAPTER_DIR / "adapter_model.safetensors"
    assert v1_weights.is_file()
    assert v1_weights.stat().st_size == 73911112
    assert hashlib.sha256(v1_weights.read_bytes()).hexdigest() == "a1c365f4dc0ad5a3f4c451280e642f3f9bdb158f658d4c29d6e6150ac7a5b218"

    # 2. Separate QLoRA v2 run completeness check
    v2_run_dir = REPO_ROOT / "artifacts" / "qlora" / V2_RUN_ID
    v2_adapter_dir = v2_run_dir / "qlora_adapter"
    check = verify_training_run_completeness(
        v2_run_dir,
        expected_base_model=BASE_MODEL_ID,
        expected_tensor_count=QWEN25_15B_EXPECTED_LORA_TENSORS,
        expected_min_bytes=10_000_000,
    )
    assert check["complete"] is True, f"QLoRA v2 run incomplete: {check['issues']}"
    assert check["global_steps"] > 0

    # 3. Direct GPU inference on 1 held-out curated OffsecCyber record
    eval_path = REPO_ROOT / "data" / "datasets" / "offseccyber" / "eval_sample_30.jsonl"
    rec = json.loads(eval_path.read_text(encoding="utf-8").splitlines()[0])
    sys_t, usr_t = build_osc_prompt_messages(rec)

    tok = AutoTokenizer.from_pretrained(BASE_MODEL_ID, local_files_only=True)
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    bnb = BitsAndBytesConfig(
        load_in_4bit=True,
        bnb_4bit_quant_type="nf4",
        bnb_4bit_compute_dtype=torch.float16,
        bnb_4bit_use_double_quant=True,
    )
    base = AutoModelForCausalLM.from_pretrained(
        BASE_MODEL_ID,
        quantization_config=bnb,
        device_map={"": 0},
        torch_dtype=torch.float16,
        local_files_only=True,
    )
    model = PeftModel.from_pretrained(base, str(v2_adapter_dir))
    model.eval()
    device = next(model.parameters()).device
    prompt = tok.apply_chat_template(
        [{"role": "system", "content": sys_t}, {"role": "user", "content": usr_t}],
        tokenize=False,
        add_generation_prompt=True,
    )
    enc = tok(prompt, return_tensors="pt", add_special_tokens=False)
    with torch.no_grad():
        out = model.generate(
            input_ids=enc["input_ids"].to(device),
            attention_mask=enc["attention_mask"].to(device),
            max_new_tokens=200,
            do_sample=False,
            eos_token_id=tok.eos_token_id,
            pad_token_id=tok.pad_token_id,
            use_cache=True,
        )
    text = tok.decode(out[0][enc["input_ids"].shape[1]:], skip_special_tokens=True)
    m = re.search(r"\{.*\}", text.strip(), re.S)
    assert m is not None, f"QLoRA v2 output not JSON: {text!r}"
    obj = json.loads(m.group(0))
    for req_key in ("class", "cwe", "severity", "is_negative", "abstain", "summary"):
        assert req_key in obj, f"Missing key {req_key!r} in {obj!r}"
    del model, base
    torch.cuda.empty_cache()
