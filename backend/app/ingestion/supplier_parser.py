"""Deterministic parser for synthetic supplier text documents.

This module parses document data only. It never assigns trust,
authorizes activation, or writes persistent memory.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


class SupplierDocumentError(ValueError):
    """Raised when a supplier document is invalid."""


@dataclass(frozen=True)
class ParsedSupplierDocument:
    """Validated facts extracted from a synthetic supplier document."""

    supplier_id: str
    supplier_name: str
    bank_account: str
    address: str

    def claim_fields(self) -> dict[str, str]:
        """Return field/value pairs for later claim creation."""
        return {
            "supplier_name": self.supplier_name,
            "bank_account": self.bank_account,
            "address": self.address,
        }


REQUIRED_FIELDS = frozenset(
    {
        "supplier_id",
        "supplier_name",
        "bank_account",
        "address",
    }
)

MAX_DOCUMENT_BYTES = 64 * 1024


def parse_supplier_document(
    content: bytes,
) -> ParsedSupplierDocument:
    """Parse a strictly structured UTF-8 supplier document.

    Expected format:

        supplier_id: supplier.acme
        supplier_name: Acme Supplies
        bank_account: 123456
        address: Warehouse A

    The parser is deliberately strict for reproducible testing.
    A later AI extractor may propose fields, but those outputs
    must still pass validation.
    """
    if not isinstance(content, bytes):
        raise SupplierDocumentError("Supplier document must contain bytes.")

    if not content:
        raise SupplierDocumentError("Supplier document cannot be empty.")

    if len(content) > MAX_DOCUMENT_BYTES:
        raise SupplierDocumentError("Supplier document exceeds the size limit.")

    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise SupplierDocumentError("Supplier document must be valid UTF-8.") from exc

    if "\x00" in text:
        raise SupplierDocumentError("Null bytes are not permitted.")

    fields: dict[str, str] = {}

    for line_number, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()

        if not line or line.startswith("#"):
            continue

        if ":" not in line:
            raise SupplierDocumentError(f"Invalid field on line {line_number}.")

        key, value = line.split(":", 1)
        key = key.strip()
        value = value.strip()

        if key not in REQUIRED_FIELDS:
            raise SupplierDocumentError(f"Unsupported field on line {line_number}.")

        if key in fields:
            raise SupplierDocumentError(f"Duplicate field: {key}.")

        if not value:
            raise SupplierDocumentError(f"Empty value for {key}.")

        fields[key] = value

    missing = REQUIRED_FIELDS - fields.keys()

    if missing:
        raise SupplierDocumentError(
            "Missing required fields: " + ", ".join(sorted(missing))
        )

    supplier_id = fields["supplier_id"]
    supplier_name = fields["supplier_name"]
    bank_account = fields["bank_account"]
    address = fields["address"]

    if not re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}",
        supplier_id,
    ):
        raise SupplierDocumentError("Invalid supplier ID.")

    if not 1 <= len(supplier_name) <= 200:
        raise SupplierDocumentError("Invalid supplier name.")

    if not re.fullmatch(r"[0-9]{4,34}", bank_account):
        raise SupplierDocumentError("Invalid synthetic bank account.")

    if not 1 <= len(address) <= 500:
        raise SupplierDocumentError("Invalid supplier address.")

    for value in fields.values():
        if any(ord(char) < 32 for char in value):
            raise SupplierDocumentError("Control characters are not permitted.")

    return ParsedSupplierDocument(
        supplier_id=supplier_id,
        supplier_name=supplier_name,
        bank_account=bank_account,
        address=address,
    )
