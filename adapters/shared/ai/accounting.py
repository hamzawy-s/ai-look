"""AI token, USD cost, context-window, rate-limit, and health accounting (Phase 8)."""
from __future__ import annotations

import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Deque, Dict, List, Optional

from .models import AIBudgetConfig, ModelHealthState, ModelProfile, TokenUsageRecord


class AIBudgetExceededError(RuntimeError):
    """Raised when an AI call would exceed global, per-model, or per-task budgets."""


class ContextWindowExceededError(ValueError):
    """Raised when a request's estimated tokens exceed the model context window."""


class RateLimitExceededError(RuntimeError):
    """Raised when a model exceeds its configured requests-per-minute limit."""


@dataclass
class _Reservation:
    model_id: str
    task_id: str
    est_tokens: int
    est_cost_usd: float


class AIBudgetTracker:
    """Thread-safe atomic reservation & settlement tracker for AI usage."""

    def __init__(self, config: Optional[AIBudgetConfig] = None) -> None:
        self.config = config or AIBudgetConfig()
        self._lock = threading.RLock()
        self._total_tokens = 0
        self._total_cost_usd = 0.0
        self._total_requests = 0
        self._model_tokens: Dict[str, int] = {}
        self._model_cost_usd: Dict[str, float] = {}
        self._task_tokens: Dict[str, int] = {}
        self._task_cost_usd: Dict[str, float] = {}
        self._records: List[TokenUsageRecord] = []

    def can_afford(self, profile: ModelProfile, task_id: str, input_tokens: int, max_output_tokens: int) -> bool:
        try:
            self._check_limits(profile, task_id, input_tokens, max_output_tokens)
            return True
        except (AIBudgetExceededError, ContextWindowExceededError):
            return False

    def _check_limits(self, profile: ModelProfile, task_id: str, input_tokens: int, max_output_tokens: int) -> float:
        est_tokens = max(1, input_tokens) + max(0, max_output_tokens)
        if est_tokens > profile.context_window_tokens:
            raise ContextWindowExceededError(
                f"request needs {est_tokens} tokens, exceeding context window "
                f"{profile.context_window_tokens} for {profile.model_id!r}"
            )
        est_cost = profile.estimate_cost_usd(input_tokens, max_output_tokens)
        cfg = self.config
        if cfg.max_total_requests is not None and self._total_requests + 1 > cfg.max_total_requests:
            raise AIBudgetExceededError("global AI request budget exceeded")
        if cfg.max_total_tokens is not None and self._total_tokens + est_tokens > cfg.max_total_tokens:
            raise AIBudgetExceededError("global AI token budget exceeded")
        if cfg.max_total_cost_usd is not None and self._total_cost_usd + est_cost > cfg.max_total_cost_usd + 1e-12:
            raise AIBudgetExceededError("global AI cost budget exceeded")

        m_tok_cap = cfg.per_model_max_tokens.get(profile.model_id)
        if m_tok_cap is not None and self._model_tokens.get(profile.model_id, 0) + est_tokens > m_tok_cap:
            raise AIBudgetExceededError(f"per-model token budget exceeded for {profile.model_id!r}")
        m_cost_cap = cfg.per_model_max_cost_usd.get(profile.model_id)
        if m_cost_cap is not None and self._model_cost_usd.get(profile.model_id, 0.0) + est_cost > m_cost_cap + 1e-12:
            raise AIBudgetExceededError(f"per-model cost budget exceeded for {profile.model_id!r}")

        t_tok_cap = cfg.per_task_max_tokens.get(task_id, cfg.default_task_max_tokens)
        if t_tok_cap is not None and self._task_tokens.get(task_id, 0) + est_tokens > t_tok_cap:
            raise AIBudgetExceededError(f"per-task token budget exceeded for {task_id!r}")
        t_cost_cap = cfg.per_task_max_cost_usd.get(task_id, cfg.default_task_max_cost_usd)
        if t_cost_cap is not None and self._task_cost_usd.get(task_id, 0.0) + est_cost > t_cost_cap + 1e-12:
            raise AIBudgetExceededError(f"per-task cost budget exceeded for {task_id!r}")
        return est_cost

    def reserve(self, profile: ModelProfile, task_id: str, input_tokens: int, max_output_tokens: int) -> _Reservation:
        with self._lock:
            est_cost = self._check_limits(profile, task_id, input_tokens, max_output_tokens)
            est_tokens = max(1, input_tokens) + max(0, max_output_tokens)
            self._total_requests += 1
            self._total_tokens += est_tokens
            self._total_cost_usd += est_cost
            self._model_tokens[profile.model_id] = self._model_tokens.get(profile.model_id, 0) + est_tokens
            self._model_cost_usd[profile.model_id] = self._model_cost_usd.get(profile.model_id, 0.0) + est_cost
            self._task_tokens[task_id] = self._task_tokens.get(task_id, 0) + est_tokens
            self._task_cost_usd[task_id] = self._task_cost_usd.get(task_id, 0.0) + est_cost
            return _Reservation(profile.model_id, task_id, est_tokens, est_cost)

    def settle(self, reservation: _Reservation, record: TokenUsageRecord, *, release_on_failure: bool = True) -> None:
        with self._lock:
            if not record.success and release_on_failure:
                actual_tokens = record.input_tokens + record.output_tokens
                actual_cost = record.cost_usd
            else:
                actual_tokens = record.input_tokens + record.output_tokens
                actual_cost = record.cost_usd
            tok_delta = actual_tokens - reservation.est_tokens
            cost_delta = actual_cost - reservation.est_cost_usd
            self._total_tokens = max(0, self._total_tokens + tok_delta)
            self._total_cost_usd = max(0.0, self._total_cost_usd + cost_delta)
            self._model_tokens[reservation.model_id] = max(
                0, self._model_tokens.get(reservation.model_id, 0) + tok_delta
            )
            self._model_cost_usd[reservation.model_id] = max(
                0.0, self._model_cost_usd.get(reservation.model_id, 0.0) + cost_delta
            )
            self._task_tokens[reservation.task_id] = max(
                0, self._task_tokens.get(reservation.task_id, 0) + tok_delta
            )
            self._task_cost_usd[reservation.task_id] = max(
                0.0, self._task_cost_usd.get(reservation.task_id, 0.0) + cost_delta
            )
            self._records.append(record)

    @property
    def total_tokens(self) -> int:
        with self._lock:
            return self._total_tokens

    @property
    def total_cost_usd(self) -> float:
        with self._lock:
            return round(self._total_cost_usd, 8)

    @property
    def total_requests(self) -> int:
        with self._lock:
            return self._total_requests

    def usage_records(self) -> List[TokenUsageRecord]:
        with self._lock:
            return list(self._records)

    def summary(self) -> Dict[str, object]:
        with self._lock:
            return {
                "total_requests": self._total_requests,
                "total_tokens": self._total_tokens,
                "total_cost_usd": round(self._total_cost_usd, 8),
                "model_tokens": dict(self._model_tokens),
                "task_tokens": dict(self._task_tokens),
            }


class SlidingWindowRateLimiter:
    """In-memory per-model sliding 60-second rate limiter."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._events: Dict[str, Deque[float]] = {}

    def check_and_record(self, model_id: str, max_rpm: int, now: Optional[float] = None) -> None:
        if max_rpm <= 0:
            raise RateLimitExceededError(f"model {model_id!r} has non-positive rate limit")
        ts = time.monotonic() if now is None else now
        cutoff = ts - 60.0
        with self._lock:
            bucket = self._events.setdefault(model_id, deque())
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= max_rpm:
                raise RateLimitExceededError(
                    f"model {model_id!r} exceeded rate limit ({max_rpm} RPM)"
                )
            bucket.append(ts)


class ModelHealthTracker:
    """Consecutive-failure circuit breaker for registered AI models."""

    def __init__(self, failure_threshold: int = 3, cooldown_seconds: float = 30.0) -> None:
        self.failure_threshold = max(1, int(failure_threshold))
        self.cooldown_seconds = max(0.0, float(cooldown_seconds))
        self._lock = threading.RLock()
        self._failures: Dict[str, int] = {}
        self._opened_at: Dict[str, float] = {}
        self._states: Dict[str, ModelHealthState] = {}

    def record_success(self, model_id: str) -> None:
        with self._lock:
            self._failures[model_id] = 0
            self._opened_at.pop(model_id, None)
            self._states[model_id] = ModelHealthState.HEALTHY

    def record_failure(self, model_id: str) -> ModelHealthState:
        with self._lock:
            count = self._failures.get(model_id, 0) + 1
            self._failures[model_id] = count
            if count >= self.failure_threshold:
                self._opened_at[model_id] = time.monotonic()
                self._states[model_id] = ModelHealthState.OPEN_CIRCUIT
            else:
                self._states[model_id] = ModelHealthState.DEGRADED
            return self._states[model_id]

    def state(self, model_id: str, *, tested: bool = True) -> ModelHealthState:
        with self._lock:
            if not tested:
                return ModelHealthState.UNTESTED
            st = self._states.get(model_id, ModelHealthState.HEALTHY)
            if st == ModelHealthState.OPEN_CIRCUIT:
                opened = self._opened_at.get(model_id, 0.0)
                if time.monotonic() - opened >= self.cooldown_seconds:
                    self._states[model_id] = ModelHealthState.DEGRADED
                    self._opened_at.pop(model_id, None)
                    return ModelHealthState.DEGRADED
            return st

    def is_available(self, model_id: str, *, tested: bool = True) -> bool:
        return self.state(model_id, tested=tested) not in (
            ModelHealthState.OPEN_CIRCUIT,
            ModelHealthState.UNTESTED,
        )
