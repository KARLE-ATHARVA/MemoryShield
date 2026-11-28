"""B4.5 — Real IBM Granite smoke test via local Ollama.

This test performs an actual inference against granite4:micro.
It is skipped automatically when Ollama is unreachable, so it
never blocks CI. Run locally with:

    TEST_DATABASE_URL=... pytest tests/test_granite_smoke.py -v -s

A passing run proves real Granite inference works end-to-end.
Results are logged but NOT persisted to the database; this is
a transport and schema-validation smoke test only.
"""

from __future__ import annotations

import pytest

from app.intelligence.granite_extractor import GraniteSupplierExtractor
from app.intelligence.ollama_client import (
    OllamaClient,
    OllamaConfig,
    OllamaUnavailableError,
)

OLLAMA_BASE_URL = "http://localhost:11434"
GRANITE_MODEL = "granite4:micro"

SYNTHETIC_DOCUMENT = """\
supplier_id: supplier.acme
supplier_name: Acme Supplies Ltd
bank_account: 78901234
address: 42 Industrial Park, Springfield
"""


def _ollama_available() -> bool:
    try:
        import httpx

        r = httpx.get(f"{OLLAMA_BASE_URL}/api/version", timeout=3.0)
        return r.status_code == 200
    except (httpx.ConnectError, httpx.TimeoutException, OSError, ValueError):
        return False


@pytest.fixture(scope="module", autouse=False)
def require_ollama():
    if not _ollama_available():
        pytest.skip("Ollama service not reachable at localhost:11434")


def test_granite_inference_returns_structured_output(require_ollama):
    """Real Granite inference: structured output on a synthetic supplier document."""
    config = OllamaConfig(
        base_url=OLLAMA_BASE_URL,
        model=GRANITE_MODEL,
        timeout=120.0,
    )
    client = OllamaClient(config)
    extractor = GraniteSupplierExtractor(client=client)

    result = extractor.extract(SYNTHETIC_DOCUMENT)

    # The model must return an object with the right schema.
    assert result.trust_status == "unverified"
    assert result.model_used == GRANITE_MODEL

    # For a well-structured document, the model should extract
    # at least one populated field. We do NOT assert exact values
    # since LLM output is non-deterministic.
    all_fields = [
        result.supplier_id,
        result.supplier_name,
        result.bank_account,
        result.address,
    ]
    non_empty = [f for f in all_fields if f.strip()]
    assert non_empty, f"Granite returned no populated fields. Full result: {result}"

    print("\n[SMOKE TEST] granite4:micro extraction result:")
    print(f"  supplier_id:   {result.supplier_id!r}")
    print(f"  supplier_name: {result.supplier_name!r}")
    print(f"  bank_account:  {result.bank_account!r}")
    print(f"  address:       {result.address!r}")
    print(f"  trust_status:  {result.trust_status!r}")
    print(f"  model_used:    {result.model_used!r}")


def test_granite_unavailable_raises_cleanly():
    """Verifies the client raises OllamaUnavailableError on bad URL."""
    config = OllamaConfig(
        base_url="http://localhost:19999",  # nothing listening here
        model=GRANITE_MODEL,
        timeout=3.0,
    )
    client = OllamaClient(config)
    extractor = GraniteSupplierExtractor(client=client)
    with pytest.raises(OllamaUnavailableError):
        extractor.extract(SYNTHETIC_DOCUMENT)
