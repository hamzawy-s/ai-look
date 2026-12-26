"""Phase 14 tests: Docker Compose isolation invariants & lab scope policy validation."""
from __future__ import annotations

from pathlib import Path

from adapters.adapter2.cli import load_scope_policy_file

REPO_ROOT = Path(__file__).resolve().parent.parent
COMPOSE_PATH = REPO_ROOT / "lab" / "docker-compose.yml"
SCOPE_PATH = REPO_ROOT / "lab" / "lab-scope.json"


def test_docker_compose_enforces_loopback_isolation_and_hardening():
    raw_lines = COMPOSE_PATH.read_text(encoding="utf-8").splitlines()
    text = "\n".join(line for line in raw_lines if not line.lstrip().startswith("#"))
    # Forbidden insecure Docker configurations.
    assert "network_mode: host" not in text
    assert "privileged: true" not in text
    assert "docker.sock" not in text
    assert "0.0.0.0:" not in text

    # Required isolation, hardening, and healthcheck primitives.
    assert "internal: true" in text
    assert "ailook_lab_loopback" in text
    assert "ailook_lab_internal" in text
    assert text.count("no-new-privileges:true") >= 10
    assert text.count("healthcheck:") >= 10

    # Expected Phase 13/14 local ports bound strictly to 127.0.0.1.
    for mapping in (
        '"127.0.0.1:13000:3000"',
        '"127.0.0.1:19000:8080"',
        '"127.0.0.1:18080:8080"',
        '"127.0.0.1:18081:80"',
        '"127.0.0.1:18888:80"',
    ):
        assert mapping in text

    # Database/backend services must not publish ports to the host.
    assert "5432:" not in text
    assert "27017:" not in text
    assert "8025:" not in text


def test_lab_scope_json_authorizes_only_exact_loopback_lab_ports():
    policy = load_scope_policy_file(SCOPE_PATH)
    for port in (13000, 18080, 18081, 18888, 19000):
        assert policy.is_authorized(f"http://127.0.0.1:{port}/", "GET") is True
    # Excluded logout route & non-lab ports/hosts fail closed.
    assert policy.is_authorized("http://127.0.0.1:13000/logout", "GET") is False
    assert policy.is_authorized("http://127.0.0.1:9999/", "GET") is False
    assert policy.is_authorized("https://example.com/", "GET") is False
    assert policy.is_assessment_type_allowed("WAF_LAB") is True
    assert policy.is_assessment_type_allowed("LAB_FIXTURE") is True
