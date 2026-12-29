"""Optional OpenAI-compatible local GPU server for the verified QLoRA adapter.

Exposes the exact contract expected by ``ai_intelligence.serving``:
    GET  /health
    GET  /v1/models
    POST /v1/chat/completions

Heavy ML libraries (``torch``, ``transformers``, ``peft``, ``bitsandbytes``)
are imported lazily inside ``load_model_bundle()`` so CPU-only CI environments
can safely compile and import this module without GPU packages installed.
"""
from __future__ import annotations

import argparse
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel, Field

from .dataset import BASE_MODEL_ID, BASE_MODEL_REVISION
from .qlora_pipeline import (
    QWEN25_15B_EXPECTED_LORA_TENSORS,
    resolve_cached_model_revision,
    verify_adapter_artifact,
)


class _ChatMessage(BaseModel):
    role: str
    content: str


class _ChatCompletionRequest(BaseModel):
    model: Optional[str] = None
    messages: List[_ChatMessage] = Field(min_length=1)
    max_tokens: int = Field(default=220, ge=1, le=1024)
    temperature: float = Field(default=0.0, ge=0.0, le=2.0)


class LocalQLoRABackend:
    """Thread-safe NF4 base + verified PEFT LoRA adapter inference engine."""

    def __init__(
        self,
        *,
        adapter_dir: str | Path,
        base_model_id: str = BASE_MODEL_ID,
        model_id: str = "ai-look-qlora-qwen2.5-1.5b",
        verify_tensor_count: Optional[int] = QWEN25_15B_EXPECTED_LORA_TENSORS,
    ) -> None:
        self.adapter_dir = Path(adapter_dir).resolve()
        self.base_model_id = base_model_id
        self.model_id = model_id
        self.verification = verify_adapter_artifact(
            self.adapter_dir,
            expected_base_model=base_model_id,
            expected_tensor_count=verify_tensor_count,
            expected_min_bytes=10_000_000,
        )
        if not self.verification["valid"]:
            raise ValueError(f"Adapter verification failed: {self.verification['issues']}")
        self.adapter_sha256: str = str(self.verification["sha256"])
        self.base_model_revision: str = (
            resolve_cached_model_revision(base_model_id) or BASE_MODEL_REVISION
        )
        self._model: Any = None
        self._tokenizer: Any = None
        self._device: Any = None
        self._lock = threading.Lock()
        self._loaded_at: Optional[str] = None

    def load(self) -> None:
        if self._model is not None:
            return
        import torch  # type: ignore[import-not-found]
        from peft import PeftModel  # type: ignore[import-not-found]
        from transformers import (  # type: ignore[import-not-found]
            AutoModelForCausalLM,
            AutoTokenizer,
            BitsAndBytesConfig,
        )

        if not torch.cuda.is_available():
            raise RuntimeError("CUDA GPU is required for LocalQLoRABackend")
        tok = AutoTokenizer.from_pretrained(self.base_model_id, local_files_only=True)
        if tok.pad_token is None:
            tok.pad_token = tok.eos_token
        bnb = BitsAndBytesConfig(
            load_in_4bit=True,
            bnb_4bit_quant_type="nf4",
            bnb_4bit_compute_dtype=torch.float16,
            bnb_4bit_use_double_quant=True,
        )
        base = AutoModelForCausalLM.from_pretrained(
            self.base_model_id,
            quantization_config=bnb,
            device_map={"": 0},
            torch_dtype=torch.float16,
            local_files_only=True,
        )
        model = PeftModel.from_pretrained(base, str(self.adapter_dir))
        model.eval()
        self._tokenizer = tok
        self._model = model
        self._device = next(model.parameters()).device
        self._loaded_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    def generate(self, messages: List[Dict[str, str]], *, max_tokens: int = 220) -> Dict[str, Any]:
        self.load()
        import torch  # type: ignore[import-not-found]

        with self._lock:
            self._tokenizer.padding_side = "right"
            prompt_text = self._tokenizer.apply_chat_template(
                messages, tokenize=False, add_generation_prompt=True
            )
            enc = self._tokenizer(prompt_text, return_tensors="pt", add_special_tokens=False)
            input_ids = enc["input_ids"].to(self._device)
            attention_mask = enc["attention_mask"].to(self._device)
            started = time.perf_counter()
            with torch.no_grad():
                out = self._model.generate(
                    input_ids=input_ids,
                    attention_mask=attention_mask,
                    max_new_tokens=max_tokens,
                    do_sample=False,
                    eos_token_id=self._tokenizer.eos_token_id,
                    pad_token_id=self._tokenizer.pad_token_id,
                    use_cache=True,
                )
            latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
            gen = out[0][input_ids.shape[1]:]
            content = self._tokenizer.decode(gen, skip_special_tokens=True)
            return {
                "content": content,
                "prompt_tokens": int(input_ids.shape[1]),
                "completion_tokens": int(gen.shape[0]),
                "latency_ms": latency_ms,
            }

    def metadata(self) -> Dict[str, Any]:
        return {
            "model_id": self.model_id,
            "base_model_id": self.base_model_id,
            "base_model_revision": self.base_model_revision,
            "adapter_sha256": self.adapter_sha256,
            "adapter_bytes": self.verification["weights_bytes"],
            "loaded": self._model is not None,
            "loaded_at": self._loaded_at,
        }


def create_qlora_server_app(
    backend: LocalQLoRABackend,
    *,
    preload: bool = True,
) -> FastAPI:
    app = FastAPI(title="AI Look Local QLoRA Adapter Server", version="1.0.0")
    if preload:
        backend.load()

    @app.get("/health")
    def health() -> Dict[str, Any]:
        return {"status": "ok", **backend.metadata()}

    @app.get("/v1/models")
    def list_models() -> Dict[str, Any]:
        return {
            "object": "list",
            "data": [
                {
                    "id": backend.model_id,
                    "object": "model",
                    "owned_by": "ai-look-local",
                    "base_model": backend.base_model_id,
                    "base_model_revision": backend.base_model_revision,
                    "adapter_sha256": backend.adapter_sha256,
                }
            ],
        }

    @app.post("/v1/chat/completions")
    def chat_completions(req: _ChatCompletionRequest, request: Request) -> Dict[str, Any]:
        trace_id = request.headers.get("X-Request-ID") or uuid.uuid4().hex[:12]
        if req.model and req.model != backend.model_id:
            raise HTTPException(status_code=404, detail=f"Model {req.model!r} not served")
        messages = [{"role": m.role, "content": m.content} for m in req.messages]
        out = backend.generate(messages, max_tokens=req.max_tokens)
        return {
            "id": f"chatcmpl-{trace_id}",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": backend.model_id,
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": out["content"]},
                    "finish_reason": "stop",
                }
            ],
            "usage": {
                "prompt_tokens": out["prompt_tokens"],
                "completion_tokens": out["completion_tokens"],
                "total_tokens": out["prompt_tokens"] + out["completion_tokens"],
            },
            "ai_look_meta": {
                "trace_id": trace_id,
                "adapter_sha256": backend.adapter_sha256,
                "latency_ms": out["latency_ms"],
            },
        }

    return app


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Serve verified AI Look QLoRA adapter over loopback HTTP")
    parser.add_argument("--adapter-dir", required=True, help="Path to verified qlora_adapter directory")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8001)
    parser.add_argument("--model-id", default="ai-look-qlora-qwen2.5-1.5b")
    args = parser.parse_args(argv)

    import uvicorn

    backend = LocalQLoRABackend(adapter_dir=args.adapter_dir, model_id=args.model_id)
    app = create_qlora_server_app(backend, preload=True)
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
