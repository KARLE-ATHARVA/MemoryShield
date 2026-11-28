"""B4 unit tests for the Ollama client and Granite extractor.

All tests use mocked HTTP responses. No live Ollama server required.
Real smoke tests are in test_granite_smoke.py (skipped in CI).
"""

from __future__ import annotations

import json
from unittest.mock import MagicMock, patch

import httpx
import pytest

from app.intelligence.granite_extractor import (
    ExtractionValidationError,
    GraniteExtractionResult,
    GraniteSupplierExtractor,
)
from app.intelligence.ollama_client import (
    OllamaClient,
    OllamaConfig,
    OllamaInferenceError,
    OllamaResponseError,
    OllamaUnavailableError,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

VALID_PAYLOAD = {
    "supplier_id": "supplier.acme",
    "supplier_name": "Acme Supplies",
    "bank_account": "123456",
    "address": "Warehouse A, Phoenix",
}


def _mock_ollama_response(content: str, status_code: int = 200) -> MagicMock:
    mock = MagicMock(spec=httpx.Response)
    mock.status_code = status_code
    mock.text = content
    mock.json.return_value = {"message": {"role": "assistant", "content": content}}
    return mock


# ---------------------------------------------------------------------------
# OllamaClient — transport tests
# ---------------------------------------------------------------------------


def test_ollama_client_returns_content_on_success():
    with patch("httpx.post") as mock_post:
        mock_post.return_value = _mock_ollama_response(json.dumps(VALID_PAYLOAD))
        client = OllamaClient()
        result = client.chat([{"role": "user", "content": "hi"}])

    assert result == json.dumps(VALID_PAYLOAD)


def test_ollama_client_raises_unavailable_on_connect_error():
    with patch("httpx.post", side_effect=httpx.ConnectError("refused")):
        client = OllamaClient()
        with pytest.raises(OllamaUnavailableError, match="unreachable"):
            client.chat([{"role": "user", "content": "hi"}])


def test_ollama_client_raises_unavailable_on_timeout():
    with patch(
        "httpx.post",
        side_effect=httpx.TimeoutException("timeout"),
    ):
        client = OllamaClient()
        with pytest.raises(OllamaUnavailableError):
            client.chat([{"role": "user", "content": "hi"}])


def test_ollama_client_raises_inference_error_on_non_200():
    with patch("httpx.post") as mock_post:
        resp = MagicMock(spec=httpx.Response)
        resp.status_code = 500
        resp.text = "internal server error"
        mock_post.return_value = resp

        client = OllamaClient()
        with pytest.raises(OllamaInferenceError, match="HTTP 500"):
            client.chat([{"role": "user", "content": "hi"}])


def test_ollama_client_raises_response_error_on_bad_json():
    with patch("httpx.post") as mock_post:
        resp = MagicMock(spec=httpx.Response)
        resp.status_code = 200
        resp.text = "not json"
        resp.json.side_effect = json.JSONDecodeError("err", "not json", 0)
        mock_post.return_value = resp

        client = OllamaClient()
        with pytest.raises(OllamaResponseError):
            client.chat([{"role": "user", "content": "hi"}])


def test_ollama_client_uses_configured_model():
    config = OllamaConfig(model="granite4:micro", base_url="http://localhost:11434")
    with patch("httpx.post") as mock_post:
        mock_post.return_value = _mock_ollama_response('{"ok": true}')
        # patch response to have message key
        mock_post.return_value.json.return_value = {
            "message": {"role": "assistant", "content": "hello"}
        }
        client = OllamaClient(config)
        result = client.chat([{"role": "user", "content": "hi"}])

    assert result == "hello"
    call_kwargs = mock_post.call_args
    assert call_kwargs[1]["json"]["model"] == "granite4:micro"


# ---------------------------------------------------------------------------
# GraniteSupplierExtractor — extraction logic tests
# ---------------------------------------------------------------------------


def _make_extractor_with_response(content: str) -> GraniteSupplierExtractor:
    mock_client = MagicMock(spec=OllamaClient)
    mock_client.model = "granite4:micro"
    mock_client.chat.return_value = content
    return GraniteSupplierExtractor(client=mock_client)


def test_extractor_returns_valid_result_on_good_json():
    extractor = _make_extractor_with_response(json.dumps(VALID_PAYLOAD))
    result = extractor.extract("supplier_id: supplier.acme\nbank_account: 123456")

    assert isinstance(result, GraniteExtractionResult)
    assert result.supplier_id == "supplier.acme"
    assert result.supplier_name == "Acme Supplies"
    assert result.bank_account == "123456"
    assert result.address == "Warehouse A, Phoenix"
    assert result.trust_status == "unverified"


def test_extractor_trust_status_is_always_unverified():
    extractor = _make_extractor_with_response(json.dumps(VALID_PAYLOAD))
    result = extractor.extract("any text")
    assert result.trust_status == "unverified"


def test_extractor_raises_on_malformed_json():
    extractor = _make_extractor_with_response("not json at all {{")
    with pytest.raises(ExtractionValidationError, match="not valid JSON"):
        extractor.extract("some text")


def test_extractor_raises_on_non_object_json():
    extractor = _make_extractor_with_response('["list", "not", "object"]')
    with pytest.raises(ExtractionValidationError, match="JSON object"):
        extractor.extract("some text")


def test_extractor_raises_on_unsupported_field():
    bad = dict(VALID_PAYLOAD)
    bad["payment_method"] = "wire"
    extractor = _make_extractor_with_response(json.dumps(bad))
    with pytest.raises(ExtractionValidationError, match="unsupported fields"):
        extractor.extract("some text")


def test_extractor_raises_on_non_string_field():
    bad = dict(VALID_PAYLOAD)
    bad["bank_account"] = 123456  # integer, not string
    extractor = _make_extractor_with_response(json.dumps(bad))
    with pytest.raises(ExtractionValidationError, match="must be a string"):
        extractor.extract("some text")


def test_extractor_accepts_missing_optional_fields():
    partial = {
        "supplier_id": "s.x",
        "supplier_name": "",
        "bank_account": "",
        "address": "",
    }
    extractor = _make_extractor_with_response(json.dumps(partial))
    result = extractor.extract("partial doc")
    assert result.supplier_id == "s.x"
    assert result.bank_account == ""


def test_extractor_proposed_claim_fields_excludes_empty():
    partial = {
        "supplier_id": "s.x",
        "supplier_name": "Acme",
        "bank_account": "",
        "address": "",
    }
    extractor = _make_extractor_with_response(json.dumps(partial))
    result = extractor.extract("partial doc")
    fields = result.proposed_claim_fields()
    assert "supplier_name" in fields
    assert "bank_account" not in fields
    assert "address" not in fields


def test_extractor_raises_on_empty_input():
    extractor = _make_extractor_with_response(json.dumps(VALID_PAYLOAD))
    with pytest.raises(ValueError, match="required"):
        extractor.extract("")


def test_extractor_raises_on_unavailable_service():
    mock_client = MagicMock(spec=OllamaClient)
    mock_client.model = "granite4:micro"
    mock_client.chat.side_effect = OllamaUnavailableError("refused")
    extractor = GraniteSupplierExtractor(client=mock_client)
    with pytest.raises(OllamaUnavailableError):
        extractor.extract("some text")


def test_extractor_raises_on_timeout():
    mock_client = MagicMock(spec=OllamaClient)
    mock_client.model = "granite4:micro"
    mock_client.chat.side_effect = OllamaUnavailableError("timeout")
    extractor = GraniteSupplierExtractor(client=mock_client)
    with pytest.raises(OllamaUnavailableError):
        extractor.extract("some text")
