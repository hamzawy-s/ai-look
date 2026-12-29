"""Safe JSON classical-ML triage runtime.

The model is advisory only. It never confirms/discards a finding and never
changes authoritative status, CWE, CVSS, severity, target, or fingerprint.
Runtime uses only stdlib and a bounded JSON artifact (no pickle/joblib).
"""
from __future__ import annotations

import hashlib
import json
import math
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Optional

_TOKEN_RE = re.compile(r"\b\w\w+\b", re.UNICODE)
_CVE_RE = re.compile(r"CVE-\d{4}-\d+", re.IGNORECASE)
_MAX_ARTIFACT_BYTES = 25 * 1024 * 1024


class MLModelError(ValueError):
    """Raised when an ML artifact is missing, corrupt, or unsupported."""


def normalize_ml_text(text: str) -> str:
    return _CVE_RE.sub("CVEID", text or "")


def word_ngrams(text: str, max_n: int = 2) -> Counter[str]:
    tokens = _TOKEN_RE.findall(normalize_ml_text(text).lower())
    counts: Counter[str] = Counter()
    for n in range(1, max_n + 1):
        for i in range(len(tokens) - n + 1):
            counts[" ".join(tokens[i : i + n])] += 1
    return counts


def char_wb_ngrams(text: str, min_n: int = 3, max_n: int = 5) -> Counter[str]:
    counts: Counter[str] = Counter()
    for token in _TOKEN_RE.findall(normalize_ml_text(text).lower()):
        padded = f" {token} "
        for n in range(min_n, max_n + 1):
            for i in range(len(padded) - n + 1):
                counts[padded[i : i + n]] += 1
    return counts


@dataclass(frozen=True)
class LinearTextModel:
    labels: tuple[str, ...]
    intercept: tuple[float, ...]
    temperature: float
    features: dict[str, tuple[str, float, dict[int, float]]]

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "LinearTextModel":
        try:
            labels = tuple(str(x) for x in data["labels"])
            intercept = tuple(float(x) for x in data["intercept"])
            temperature = float(data.get("temperature", 1.0))
            raw_features = data["features"]
        except Exception as exc:
            raise MLModelError(f"invalid linear text model: {exc}") from exc
        if not labels or len(labels) != len(intercept) or temperature <= 0:
            raise MLModelError("invalid linear text model dimensions")
        features: dict[str, tuple[str, float, dict[int, float]]] = {}
        for name, raw in raw_features.items():
            kind = str(raw["kind"])
            if kind not in {"word", "char"}:
                raise MLModelError(f"unsupported feature kind: {kind}")
            weights = {int(k): float(v) for k, v in raw["weights"].items()}
            if any(i < 0 or i >= len(labels) or not math.isfinite(v) for i, v in weights.items()):
                raise MLModelError("invalid model weight")
            features[str(name)] = (kind, float(raw["idf"]), weights)
        return cls(labels, intercept, temperature, features)

    def predict_proba(self, text: str) -> list[tuple[str, float]]:
        counters = {"word": word_ngrams(text), "char": char_wb_ngrams(text)}
        values: dict[str, dict[str, float]] = {"word": {}, "char": {}}
        for name, (kind, idf, _weights) in self.features.items():
            count = counters[kind].get(name, 0)
            if count:
                values[kind][name] = (1.0 + math.log(count)) * idf
        for kind in values:
            norm = math.sqrt(sum(v * v for v in values[kind].values()))
            if norm:
                values[kind] = {k: v / norm for k, v in values[kind].items()}
        logits = list(self.intercept)
        for name, (kind, _idf, weights) in self.features.items():
            value = values[kind].get(name)
            if value is None:
                continue
            for index, coefficient in weights.items():
                logits[index] += value * coefficient
        scaled = [x / self.temperature for x in logits]
        peak = max(scaled)
        exps = [math.exp(x - peak) for x in scaled]
        total = sum(exps) or 1.0
        return sorted(
            ((label, exps[i] / total) for i, label in enumerate(self.labels)),
            key=lambda item: item[1],
            reverse=True,
        )


_TYPE_TO_CLASS = {
    "SQL_INJECTION": "sqli", "SAST-SQL-INJECTION": "sqli",
    "XSS": "xss", "REFLECTED_XSS": "xss",
    "SAST-COMMAND-INJECTION": "cmdi", "COMMAND_INJECTION": "cmdi",
    "SAST-CODE-INJECTION": "codeinj", "SAST-UNSAFE-DESERIALIZATION": "deser",
    "SAST-HARDCODED-SECRET": "secrets", "SAST-PATH-TRAVERSAL": "pathtraver",
    "SAST-SSRF": "ssrf", "SAST-WEAK-HASH": "crypto_weak",
    "SCA-VULNERABLE-DEPENDENCY": "supply_chain",
}


def finding_text(finding: Any) -> str:
    parts = [
        getattr(finding, "type", ""), getattr(finding, "target", ""),
        getattr(finding, "parameter", ""), getattr(finding, "source", ""),
        " ".join(getattr(finding, "evidence", []) or []),
        getattr(finding, "remediation", ""),
    ]
    return "\n".join(str(p) for p in parts if p).replace("_", " ").replace("-", " ")[:20000]


def false_positive_features(finding: Any, ml_confidence: float, ml_class: Optional[str]) -> dict[str, float]:
    status = str(getattr(getattr(finding, "status", ""), "value", getattr(finding, "status", "")))
    severity = str(getattr(getattr(finding, "severity", ""), "value", getattr(finding, "severity", "")))
    source = str(getattr(finding, "source", "")).upper()
    evidence = getattr(finding, "evidence", []) or []
    expected = _TYPE_TO_CLASS.get(str(getattr(finding, "type", "")).upper())
    return {
        "confidence": float(getattr(finding, "confidence", 0.0) or 0.0),
        "evidence_count": min(len(evidence), 10) / 10.0,
        "evidence_chars": min(sum(len(str(x)) for x in evidence), 5000) / 5000.0,
        "is_confirmed": 1.0 if status == "CONFIRMED" else 0.0,
        "is_reopened": 1.0 if status == "REOPENED" else 0.0,
        "severity": {"INFO": 0.0, "LOW": 0.25, "MEDIUM": 0.5, "HIGH": 0.75, "CRITICAL": 1.0}.get(severity, 0.0),
        "has_cvss": 1.0 if getattr(finding, "cvss_score", None) is not None else 0.0,
        "has_cwe": 1.0 if getattr(finding, "cwe_id", None) else 0.0,
        "has_parameter": 1.0 if getattr(finding, "parameter", None) else 0.0,
        "source_sast": 1.0 if "SAST" in source else 0.0,
        "source_sca": 1.0 if "SCA" in source else 0.0,
        "source_dast": 1.0 if any(x in source for x in ("DAST", "ADAPTER", "SQLI", "XSS")) else 0.0,
        "ml_confidence": float(ml_confidence),
        "class_agreement": 1.0 if expected and ml_class == expected else 0.0,
        "class_known": 1.0 if expected else 0.0,
    }


class MLTriage:
    def __init__(self, artifact: dict[str, Any], *, artifact_sha256: str = ""):
        if artifact.get("schema_version") != 1:
            raise MLModelError("unsupported ML artifact schema_version")
        self.artifact = artifact
        self.model_version = str(artifact.get("model_version", "unknown"))
        self.version = self.model_version
        self.artifact_sha256 = artifact_sha256
        self.class_model = LinearTextModel.from_dict(artifact["class_model"])
        self.cwe_model = LinearTextModel.from_dict(artifact["cwe_model"])
        fp = artifact.get("false_positive_model") or {}
        self.fp_intercept = float(fp.get("intercept", -1.0))
        self.fp_weights = {str(k): float(v) for k, v in (fp.get("weights") or {}).items()}

    @classmethod
    def from_path(cls, path: str | Path) -> "MLTriage":
        artifact_path = Path(path)
        if not artifact_path.is_file():
            raise MLModelError(f"ML model artifact not found: {artifact_path}")
        raw = artifact_path.read_bytes()
        if len(raw) > _MAX_ARTIFACT_BYTES:
            raise MLModelError("ML model artifact exceeds 25 MiB safety limit")
        try:
            artifact = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise MLModelError(f"corrupt ML model artifact: {exc}") from exc
        if not isinstance(artifact, dict):
            raise MLModelError("ML model artifact must be a JSON object")
        return cls(artifact, artifact_sha256=hashlib.sha256(raw).hexdigest())

    @classmethod
    def try_from_path(cls, path: str | Path | None) -> Optional["MLTriage"]:
        if not path:
            return None
        try:
            return cls.from_path(path)
        except MLModelError:
            return None

    def predict_text(self, text: str) -> dict[str, Any]:
        classes = self.class_model.predict_proba(text)
        cwes = self.cwe_model.predict_proba(text)
        return {
            "ml_class": classes[0][0],
            "ml_confidence": round(classes[0][1], 6),
            "ml_class_suggestions": [
                {"label": label, "probability": round(prob, 6)} for label, prob in classes[:5]
            ],
            "ml_cwe_suggestions": [
                {"cwe": label, "probability": round(prob, 6)} for label, prob in cwes[:5]
            ],
            "ml_model_version": self.model_version,
        }

    def annotate(self, finding: Any) -> Any:
        """Attach advisory ML fields in-place without changing authority fields."""
        before = (
            getattr(finding, "status", None), getattr(finding, "cwe_id", None),
            getattr(finding, "cvss_score", None), getattr(finding, "severity", None),
            getattr(finding, "fingerprint", None),
        )
        prediction = self.predict_text(finding_text(finding))
        features = false_positive_features(
            finding, prediction["ml_confidence"], prediction["ml_class"]
        )
        logit = self.fp_intercept + sum(
            self.fp_weights.get(name, 0.0) * value for name, value in features.items()
        )
        fp_risk = 1.0 / (1.0 + math.exp(-max(-30.0, min(30.0, logit))))
        status = str(getattr(getattr(finding, "status", ""), "value", getattr(finding, "status", "")))
        if status in {"FIXED", "FALSE_POSITIVE"}:
            adjustment = 0.0
        elif status in {"CONFIRMED", "REOPENED"}:
            adjustment = round(max(0.0, (0.5 - fp_risk) * 10.0), 2)
        else:
            adjustment = round(max(-5.0, min(5.0, (0.5 - fp_risk) * 10.0)), 2)
        finding.ml_class = prediction["ml_class"]
        finding.ml_confidence = prediction["ml_confidence"]
        finding.ml_class_suggestions = prediction["ml_class_suggestions"]
        finding.ml_cwe_suggestions = prediction["ml_cwe_suggestions"]
        finding.ml_false_positive_risk = round(fp_risk, 6)
        finding.ml_priority_adjustment = adjustment
        finding.ml_model_version = self.model_version
        finding.ml_reasons = [
            f"class={prediction['ml_class']} p={prediction['ml_confidence']:.3f}",
            f"false_positive_risk={fp_risk:.3f} (experimental lab model)",
            f"priority_adjustment={adjustment:+.2f} (bounded; advisory only)",
        ]
        after = (
            getattr(finding, "status", None), getattr(finding, "cwe_id", None),
            getattr(finding, "cvss_score", None), getattr(finding, "severity", None),
            getattr(finding, "fingerprint", None),
        )
        if before != after:
            raise AssertionError("ML annotation changed authoritative finding fields")
        return finding


def annotate_findings(findings: Iterable[Any], triage: Optional[MLTriage]) -> list[Any]:
    items = list(findings)
    if triage is None:
        return items
    for finding in items:
        observation = str(
            getattr(getattr(finding, "observation_status", ""), "value", getattr(finding, "observation_status", "PRESENT"))
        )
        if observation == "PRESENT":
            triage.annotate(finding)
            finding.priority_score = round(
                max(0.0, min(100.0, finding.priority_score + finding.ml_priority_adjustment)), 2
            )
            finding.priority_reasons = list(finding.priority_reasons) + [
                f"ml_priority_adjustment={finding.ml_priority_adjustment:+.2f}"
            ]
    return items
