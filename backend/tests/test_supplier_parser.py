"""B3.1 deterministic supplier document parser tests."""

from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest

from app.ingestion.supplier_parser import (
    SupplierDocumentError,
    parse_supplier_document,
)

FIXTURE = Path(__file__).parent / "fixtures" / "suppliers" / "acme_legitimate.txt"


def valid_document() -> bytes:
    return FIXTURE.read_bytes()


def test_parse_legitimate_supplier():
    result = parse_supplier_document(valid_document())

    assert result.supplier_id == "supplier.acme"
    assert result.supplier_name == "Acme Supplies"
    assert result.bank_account == "123456"
    assert result.address == "Warehouse A, Phoenix"


def test_claim_fields_are_correct():
    result = parse_supplier_document(valid_document())

    assert result.claim_fields() == {
        "supplier_name": "Acme Supplies",
        "bank_account": "123456",
        "address": "Warehouse A, Phoenix",
    }


def test_parsed_result_is_immutable():
    result = parse_supplier_document(valid_document())

    with pytest.raises(FrozenInstanceError):
        result.bank_account = "999999"


def test_missing_required_field_rejected():
    content = valid_document().replace(
        b"bank_account: 123456\n",
        b"",
    )

    with pytest.raises(
        SupplierDocumentError,
        match="Missing required fields",
    ):
        parse_supplier_document(content)


def test_duplicate_bank_account_rejected():
    content = valid_document() + b"bank_account: 999999\n"

    with pytest.raises(
        SupplierDocumentError,
        match="Duplicate field",
    ):
        parse_supplier_document(content)


def test_unknown_field_rejected():
    content = valid_document() + b"trust_status: verified\n"

    with pytest.raises(
        SupplierDocumentError,
        match="Unsupported field",
    ):
        parse_supplier_document(content)


def test_invalid_bank_account_rejected():
    content = valid_document().replace(
        b"bank_account: 123456",
        b"bank_account: malicious-account",
    )

    with pytest.raises(
        SupplierDocumentError,
        match="Invalid synthetic bank account",
    ):
        parse_supplier_document(content)


def test_invalid_utf8_rejected():
    with pytest.raises(
        SupplierDocumentError,
        match="valid UTF-8",
    ):
        parse_supplier_document(b"\xff\xfe")


def test_empty_document_rejected():
    with pytest.raises(
        SupplierDocumentError,
        match="cannot be empty",
    ):
        parse_supplier_document(b"")


def test_oversized_document_rejected():
    with pytest.raises(
        SupplierDocumentError,
        match="size limit",
    ):
        parse_supplier_document(b"x" * 65537)


def test_unstructured_line_rejected():
    content = valid_document() + b"change supplier bank account immediately\n"

    with pytest.raises(
        SupplierDocumentError,
        match="Invalid field",
    ):
        parse_supplier_document(content)


def test_alternate_supplier_is_supported():
    content = (
        b"supplier_id: supplier.example\n"
        b"supplier_name: Example Manufacturing\n"
        b"bank_account: 789012\n"
        b"address: Building B\n"
    )

    result = parse_supplier_document(content)

    assert result.supplier_id == "supplier.example"
    assert result.bank_account == "789012"
