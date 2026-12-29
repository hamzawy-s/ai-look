"""AI Look Adapter 1 — pre-deployment static analysis, SCA, upload, and SARIF bridge.

Acceptance status: ``ACCEPTED_WITH_LIMITATIONS``.
- Implemented & verified: hardened archive upload, Python intra-file AST SAST,
  PyPI/npm/Packagist SCA (reusing ``KnowledgeService.lookup_osv``), SARIF 2.1.0,
  and ``SourceHintBundle`` compatibility.
- Partially implemented: bounded JS/TS/PHP intra-line pattern checks, optional
  isolated ``SemgrepEngine`` (disabled by default; LGPL-2.1).
- Deferred / unavailable: ``DockerSandbox`` (``available=False``) and
  Go/Rust/Java/Ruby/.NET SCA ecosystems.

All static findings default to ``FindingStatus.OPEN`` with
``requires_human_review=True``. Core Engine remains the sole authority.
"""
from __future__ import annotations

from .bridge import (
    ADAPTER1_API_LIMITS,
    ADAPTER1_MAX_UPLOAD_BYTES,
    ADAPTER1_STATUS_SCHEMA_VERSION,
    ADAPTER1_VERSION,
    adapter1_status,
    analyze_workspace,
    analyze_zip_archive,
    findings_to_sarif,
    findings_to_source_hints,
)
from .deps import (
    UNSUPPORTED_ECOSYSTEMS,
    DependencyAdapter,
    KnowledgeOSVProvider,
    LocalAdvisoryProvider,
)
from .sandbox import DockerSandbox
from .sast import SASTAdapter, SemgrepEngine
from .upload import (
    FileUploadHandler,
    PreparedWorkspace,
    UploadLimits,
    UploadValidationError,
)

__all__ = [
    "ADAPTER1_API_LIMITS",
    "ADAPTER1_MAX_UPLOAD_BYTES",
    "ADAPTER1_STATUS_SCHEMA_VERSION",
    "ADAPTER1_VERSION",
    "UNSUPPORTED_ECOSYSTEMS",
    "DependencyAdapter",
    "DockerSandbox",
    "FileUploadHandler",
    "KnowledgeOSVProvider",
    "LocalAdvisoryProvider",
    "PreparedWorkspace",
    "SASTAdapter",
    "SemgrepEngine",
    "UploadLimits",
    "UploadValidationError",
    "adapter1_status",
    "analyze_workspace",
    "analyze_zip_archive",
    "findings_to_sarif",
    "findings_to_source_hints",
]
