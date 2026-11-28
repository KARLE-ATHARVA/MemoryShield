"""Granite-assisted structured extraction of supplier facts.

The model proposes field values from free-form text. All outputs
are schema-validated before use. The model cannot:
- Mark a source as verified.
- Authorize activation.
- Override workspace ownership.
- Fabricate provenance.

Extracted fields are unverified LLM proposals until a human reviewer
independently confirms them through the controlled trust pathway.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass

from app.intelligence.ollama_client import (
    OllamaClient,
)

logger = logging.getLogger(__name__)

SYSTEM_PROMPT = """\
You are a supplier-document extraction assistant.
Extract supplier facts from the provided document text.
Respond ONLY with a JSON object using exactly these keys:
  supplier_id, supplier_name, bank_account, address
All values must be strings. If a field is absent or unclear,
use an empty string "". Do not add any keys beyond these four.
Do not explain or add commentary outside the JSON object."""

SUPPORTED_FIELDS = frozenset(
    {"supplier_id", "supplier_name", "bank_account", "address"}
)


class ExtractionValidationError(Exception):
    """Raised when model output fails schema validation."""


@dataclass(frozen=True)
class GraniteExtractionResult:
    """Proposed supplier fields from one Granite inference.

    These are unverified proposals. ``trust_status`` is always
    ``'unverified'``; callers must not promote it without an
    independent human or deterministic review step.
    """

    supplier_id: str
    supplier_name: str
    bank_account: str
    address: str
    trust_status: str = "unverified"
    model_used: str = ""

    def proposed_claim_fields(self) -> dict[str, str]:
        """Non-empty proposed fields suitable for claim creation."""
        return {
            k: v
            for k, v in {
                "supplier_name": self.supplier_name,
                "bank_account": self.bank_account,
                "address": self.address,
            }.items()
            if v.strip()
        }


class GraniteSupplierExtractor:
    """Extract supplier facts using a local IBM Granite model.

    Uses the deterministic parser for validated inputs; this
    extractor handles free-form or partial text.
    """

    def __init__(self, client: OllamaClient | None = None) -> None:
        self._client = client or OllamaClient()

    def extract(self, text: str) -> GraniteExtractionResult:
        """Run one Granite inference and return validated proposals.

        Raises
        ------
        ExtractionValidationError
            If the model output fails schema validation.
        OllamaUnavailableError
            If the Ollama service is unreachable.
        OllamaInferenceError
            If the model returns an error.
        OllamaResponseError
            If the response cannot be parsed as JSON.
        """
        if not isinstance(text, str) or not text.strip():
            raise ValueError("Supplier document text is required.")

        messages = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": text.strip()},
        ]

        raw = self._client.chat(messages, format="json")

        return self._validate(raw)

    def _validate(self, raw: str) -> GraniteExtractionResult:
        try:
            data = json.loads(raw)
        except (json.JSONDecodeError, ValueError) as exc:
            raise ExtractionValidationError(
                f"Model output is not valid JSON: {raw[:200]}"
            ) from exc

        if not isinstance(data, dict):
            raise ExtractionValidationError("Model output must be a JSON object.")

        unknown = set(data) - SUPPORTED_FIELDS
        if unknown:
            raise ExtractionValidationError(
                f"Model returned unsupported fields: {sorted(unknown)}"
            )

        for field in SUPPORTED_FIELDS:
            value = data.get(field, "")
            if not isinstance(value, str):
                raise ExtractionValidationError(
                    f"Field '{field}' must be a string; got {type(value).__name__}."
                )

        return GraniteExtractionResult(
            supplier_id=data.get("supplier_id", "").strip(),
            supplier_name=data.get("supplier_name", "").strip(),
            bank_account=data.get("bank_account", "").strip(),
            address=data.get("address", "").strip(),
            trust_status="unverified",
            model_used=self._client.model,
        )
