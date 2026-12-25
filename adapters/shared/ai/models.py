"""Data models and built-in presets for the shared AI Provider Manager & Router."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple


class ProviderCategory(str, Enum):
    OPENAI_COMPATIBLE = "OPENAI_COMPATIBLE"
    NATIVE_PROVIDER = "NATIVE_PROVIDER"
    AGGREGATOR = "AGGREGATOR"
    CUSTOM_ENDPOINT = "CUSTOM_ENDPOINT"
    LOCAL_INFERENCE = "LOCAL_INFERENCE"


class ProviderProtocol(str, Enum):
    OPENAI_CHAT = "OPENAI_CHAT"
    ANTHROPIC_MESSAGES = "ANTHROPIC_MESSAGES"
    GEMINI_GENERATE_CONTENT = "GEMINI_GENERATE_CONTENT"
    OLLAMA_CHAT = "OLLAMA_CHAT"


class AIRole(str, Enum):
    ASSESSMENT_PLANNER = "ASSESSMENT_PLANNER"
    RECON_REASONING = "RECON_REASONING"
    HYPOTHESIS_ANALYSIS = "HYPOTHESIS_ANALYSIS"
    ATTACK_CHAIN_REASONING = "ATTACK_CHAIN_REASONING"
    EVIDENCE_INTERPRETATION = "EVIDENCE_INTERPRETATION"
    REPORT_GENERATION = "REPORT_GENERATION"
    GENERAL_SECURITY_ASSISTANT = "GENERAL_SECURITY_ASSISTANT"


class ModelHealthState(str, Enum):
    UNTESTED = "UNTESTED"
    HEALTHY = "HEALTHY"
    DEGRADED = "DEGRADED"
    OPEN_CIRCUIT = "OPEN_CIRCUIT"


@dataclass(frozen=True)
class ProviderPreset:
    preset_id: str
    provider_name: str
    category: ProviderCategory
    protocol: ProviderProtocol
    default_endpoint: str
    requires_api_key: bool
    notes: str = ""


PROVIDER_PRESETS: Dict[str, ProviderPreset] = {
    "openai": ProviderPreset(
        preset_id="openai",
        provider_name="OpenAI",
        category=ProviderCategory.NATIVE_PROVIDER,
        protocol=ProviderProtocol.OPENAI_CHAT,
        default_endpoint="https://api.openai.com/v1",
        requires_api_key=True,
    ),
    "anthropic": ProviderPreset(
        preset_id="anthropic",
        provider_name="Anthropic",
        category=ProviderCategory.NATIVE_PROVIDER,
        protocol=ProviderProtocol.ANTHROPIC_MESSAGES,
        default_endpoint="https://api.anthropic.com/v1",
        requires_api_key=True,
    ),
    "gemini": ProviderPreset(
        preset_id="gemini",
        provider_name="Google Gemini",
        category=ProviderCategory.NATIVE_PROVIDER,
        protocol=ProviderProtocol.GEMINI_GENERATE_CONTENT,
        default_endpoint="https://generativelanguage.googleapis.com/v1beta",
        requires_api_key=True,
    ),
    "deepseek": ProviderPreset(
        preset_id="deepseek",
        provider_name="DeepSeek",
        category=ProviderCategory.OPENAI_COMPATIBLE,
        protocol=ProviderProtocol.OPENAI_CHAT,
        default_endpoint="https://api.deepseek.com/v1",
        requires_api_key=True,
    ),
    "qwen": ProviderPreset(
        preset_id="qwen",
        provider_name="Qwen (DashScope)",
        category=ProviderCategory.OPENAI_COMPATIBLE,
        protocol=ProviderProtocol.OPENAI_CHAT,
        default_endpoint="https://dashscope.aliyuncs.com/compatible-mode/v1",
        requires_api_key=True,
    ),
    "openrouter": ProviderPreset(
        preset_id="openrouter",
        provider_name="OpenRouter",
        category=ProviderCategory.AGGREGATOR,
        protocol=ProviderProtocol.OPENAI_CHAT,
        default_endpoint="https://openrouter.ai/api/v1",
        requires_api_key=True,
    ),
    "custom_openai": ProviderPreset(
        preset_id="custom_openai",
        provider_name="Custom OpenAI-Compatible",
        category=ProviderCategory.CUSTOM_ENDPOINT,
        protocol=ProviderProtocol.OPENAI_CHAT,
        default_endpoint="http://127.0.0.1:8080/v1",
        requires_api_key=False,
    ),
    "ollama": ProviderPreset(
        preset_id="ollama",
        provider_name="Ollama",
        category=ProviderCategory.LOCAL_INFERENCE,
        protocol=ProviderProtocol.OLLAMA_CHAT,
        default_endpoint="http://127.0.0.1:11434",
        requires_api_key=False,
    ),
    "llama_cpp": ProviderPreset(
        preset_id="llama_cpp",
        provider_name="llama.cpp",
        category=ProviderCategory.LOCAL_INFERENCE,
        protocol=ProviderProtocol.OPENAI_CHAT,
        default_endpoint="http://127.0.0.1:8080/v1",
        requires_api_key=False,
    ),
    "vllm": ProviderPreset(
        preset_id="vllm",
        provider_name="vLLM",
        category=ProviderCategory.LOCAL_INFERENCE,
        protocol=ProviderProtocol.OPENAI_CHAT,
        default_endpoint="http://127.0.0.1:8000/v1",
        requires_api_key=False,
    ),
}


@dataclass(frozen=True)
class ModelProfile:
    model_id: str
    provider_name: str
    category: ProviderCategory
    protocol: ProviderProtocol
    endpoint: str
    model_identifier: str
    secret_id: Optional[str] = None
    enabled: bool = False
    connection_tested: bool = False
    last_tested_at: Optional[str] = None
    last_test_error: Optional[str] = None
    context_window_tokens: int = 8192
    max_output_tokens: int = 1024
    cost_per_1k_input_usd: float = 0.0
    cost_per_1k_output_usd: float = 0.0
    rate_limit_rpm: int = 60
    timeout_seconds: float = 30.0
    parameters: Tuple[Tuple[str, Any], ...] = ()

    def parameters_dict(self) -> Dict[str, Any]:
        return dict(self.parameters)

    def estimate_cost_usd(self, input_tokens: int, output_tokens: int) -> float:
        return round(
            (max(0, input_tokens) / 1000.0) * self.cost_per_1k_input_usd
            + (max(0, output_tokens) / 1000.0) * self.cost_per_1k_output_usd,
            8,
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "model_id": self.model_id,
            "provider_name": self.provider_name,
            "category": self.category.value,
            "protocol": self.protocol.value,
            "endpoint": self.endpoint,
            "model_identifier": self.model_identifier,
            "secret_id": self.secret_id,
            "enabled": self.enabled,
            "connection_tested": self.connection_tested,
            "last_tested_at": self.last_tested_at,
            "last_test_error": self.last_test_error,
            "context_window_tokens": self.context_window_tokens,
            "max_output_tokens": self.max_output_tokens,
            "cost_per_1k_input_usd": self.cost_per_1k_input_usd,
            "cost_per_1k_output_usd": self.cost_per_1k_output_usd,
            "rate_limit_rpm": self.rate_limit_rpm,
            "timeout_seconds": self.timeout_seconds,
            "parameters": dict(self.parameters),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ModelProfile":
        params = data.get("parameters") or {}
        if isinstance(params, dict):
            param_tuple = tuple(sorted(params.items()))
        else:
            param_tuple = tuple(sorted((str(k), v) for k, v in params))
        return cls(
            model_id=str(data["model_id"]),
            provider_name=str(data["provider_name"]),
            category=ProviderCategory(data["category"]),
            protocol=ProviderProtocol(data["protocol"]),
            endpoint=str(data["endpoint"]),
            model_identifier=str(data["model_identifier"]),
            secret_id=data.get("secret_id"),
            enabled=bool(data.get("enabled", False)),
            connection_tested=bool(data.get("connection_tested", False)),
            last_tested_at=data.get("last_tested_at"),
            last_test_error=data.get("last_test_error"),
            context_window_tokens=int(data.get("context_window_tokens", 8192)),
            max_output_tokens=int(data.get("max_output_tokens", 1024)),
            cost_per_1k_input_usd=float(data.get("cost_per_1k_input_usd", 0.0)),
            cost_per_1k_output_usd=float(data.get("cost_per_1k_output_usd", 0.0)),
            rate_limit_rpm=int(data.get("rate_limit_rpm", 60)),
            timeout_seconds=float(data.get("timeout_seconds", 30.0)),
            parameters=param_tuple,
        )


@dataclass(frozen=True)
class AIBudgetConfig:
    max_total_tokens: Optional[int] = None
    max_total_cost_usd: Optional[float] = None
    max_total_requests: Optional[int] = None
    per_model_max_tokens: Dict[str, int] = field(default_factory=dict)
    per_model_max_cost_usd: Dict[str, float] = field(default_factory=dict)
    per_task_max_tokens: Dict[str, int] = field(default_factory=dict)
    per_task_max_cost_usd: Dict[str, float] = field(default_factory=dict)
    default_task_max_tokens: Optional[int] = None
    default_task_max_cost_usd: Optional[float] = None


@dataclass(frozen=True)
class AIRequest:
    role: AIRole
    prompt: str
    system_prompt: str = ""
    task_id: str = "default"
    max_output_tokens: int = 512
    temperature: float = 0.2
    untrusted_context: Dict[str, Any] = field(default_factory=dict)
    extra_parameters: Dict[str, Any] = field(default_factory=dict)

    def estimate_input_tokens(self) -> int:
        total_chars = len(self.system_prompt) + len(self.prompt)
        if self.untrusted_context:
            total_chars += len(str(self.untrusted_context))
        return max(1, (total_chars + 3) // 4)


@dataclass(frozen=True)
class TokenUsageRecord:
    task_id: str
    role: AIRole
    model_id: str
    input_tokens: int
    output_tokens: int
    cost_usd: float
    latency_ms: float
    success: bool
    timestamp: str


@dataclass(frozen=True)
class AIResponse:
    model_id: str
    provider_name: str
    protocol: ProviderProtocol
    role: AIRole
    task_id: str
    content: str
    input_tokens: int
    output_tokens: int
    cost_usd: float
    latency_ms: float
    attempted_models: Tuple[str, ...] = ()
    failover_occurred: bool = False
    authoritative_security_decision: bool = False
