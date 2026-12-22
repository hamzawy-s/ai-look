import pytest

from adapters.adapter1.sast import SASTAdapter
from core_engine import Finding


@pytest.mark.asyncio
async def test_sast_detects_php_patterns_and_maps_findings():
    scanner = SASTAdapter()

    sample_file = "tests/sast_sample/sample.php"
    findings = await scanner.scan(sample_file)

    # The sample contains a hardcoded credential,
    # insecure configuration, and an unsafe function.
    assert len(findings) >= 3

    # Every result must follow the Core Engine Finding schema.
    assert all(isinstance(item, Finding) for item in findings)

    # Every result must include source-code location evidence.
    assert all(
        any("CODE_REFERENCE:" in evidence for evidence in item.evidence)
        for item in findings
    )