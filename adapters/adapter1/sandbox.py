"""Adapter 1 sandbox interface (explicitly deferred / unavailable)."""
from __future__ import annotations

from typing import Any, Dict, List


class DockerSandbox:
    """Deferred isolated execution sandbox interface.

    No sandbox runtime is implemented in Phase 2, and the existing Docker Lab
    (``lab/``) is intentionally untouched. Callers must inspect ``status()``
    rather than assuming container isolation exists.
    """

    def status(self) -> Dict[str, Any]:
        return {
            "component": "adapter1_sandbox",
            "available": False,
            "state": "unavailable",
            "reason": "not_implemented_requires_isolated_runtime_and_authorization",
            "docker_lab_modified": False,
        }

    async def run(self, image: str, command: List[str], timeout: int = 60):
        raise NotImplementedError(
            "Adapter 1 DockerSandbox is not implemented; requires isolated runtime, "
            "resource limits, deny-by-default networking, and explicit authorization."
        )
