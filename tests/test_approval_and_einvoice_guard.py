"""Tests for CleanCoreApprovalLedger and InvoiceComplianceGuard (v1.4.0)."""

from __future__ import annotations

from decimal import Decimal

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from erp_odata_mcp.clean_core_approval_ledger import (
    ApprovalToken,
    CleanCoreApprovalLedger,
    WriteOperationRequest,
    sign_approval_token,
)
from erp_odata_mcp.invoice_compliance_guard import (
    InvoiceComplianceGuard,
    InvoiceLineItem,
    InvoicePayload,
)

SECRET = b"super-secret-erp-hmac-key-2026!"


def _make_valid_token(
    *,
    token_id: str = "APR-001",
    role: str = "finance_controller",
    tenant_id: str = "1000",
    entity_set: str = "A_PurchaseOrder",
    method: str = "POST",
    payload: dict[str, object] | None = None,
    issued: int = 1000,
    expires: int = 2000,
) -> ApprovalToken:
    return sign_approval_token(
        secret=SECRET,
        token_id=token_id,
        approver_id="alice.controller",
        approver_role=role,  # type: ignore[arg-type]
        tenant_id=tenant_id,
        entity_set=entity_set,
        http_method=method,  # type: ignore[arg-type]
        payload=payload,
        issued_at_epoch=issued,
        expires_at_epoch=expires,
    )


def test_short_secret_rejected() -> None:
    with pytest.raises(ValueError, match="at least 16 bytes"):
        CleanCoreApprovalLedger(b"short")


def test_read_operations_bypass_token_and_chain_valid() -> None:
    gate = CleanCoreApprovalLedger(SECRET)
    dec = gate.evaluate(
        WriteOperationRequest(
            request_id="r1",
            tenant_id="1000",
            entity_set="A_PurchaseOrder",
            http_method="GET",
            now_epoch=1500,
        )
    )
    assert dec.allowed is True
    assert dec.status == "ALLOW_READ"
    assert gate.verify_chain() == (True, None)
    assert len(gate.ledger) == 1


def test_missing_token_blocks_mutating_write() -> None:
    gate = CleanCoreApprovalLedger(SECRET)
    dec = gate.evaluate(
        WriteOperationRequest(
            request_id="w1",
            tenant_id="1000",
            entity_set="A_PurchaseOrder",
            http_method="POST",
            payload={"po": "4500010901"},
            now_epoch=1500,
        )
    )
    assert dec.allowed is False
    assert dec.error_code == "MISSING_APPROVAL_TOKEN"
    assert dec.jsonrpc_code == -32001


def test_valid_write_passes_once_then_replay_blocked() -> None:
    gate = CleanCoreApprovalLedger(SECRET)
    payload: dict[str, object] = {"po": "4500010901", "amount": "25000.00"}
    tok = _make_valid_token(payload=payload, role="finance_manager")
    req = WriteOperationRequest(
        request_id="w2",
        tenant_id="1000",
        entity_set="A_PurchaseOrder",
        http_method="POST",
        payload=payload,
        now_epoch=1500,
        approval_token=tok,
    )
    first = gate.evaluate(req)
    assert first.allowed is True
    assert first.status == "ALLOW_APPROVED_WRITE"

    second = gate.evaluate(req.model_copy(update={"request_id": "w3"}))
    assert second.allowed is False
    assert second.error_code == "TOKEN_REPLAYED"
    assert gate.verify_chain() == (True, None)


def test_all_token_failure_modes() -> None:
    gate = CleanCoreApprovalLedger(SECRET)
    payload: dict[str, object] = {"po": "4500010901"}
    tok = _make_valid_token(payload=payload)

    # Bad signature
    bad_sig = tok.model_copy(update={"signature_hex": "00" * 32})
    assert (
        gate.evaluate(
            WriteOperationRequest(
                request_id="f1",
                tenant_id="1000",
                entity_set="A_PurchaseOrder",
                http_method="POST",
                payload=payload,
                now_epoch=1500,
                approval_token=bad_sig,
            )
        ).error_code
        == "INVALID_TOKEN_SIGNATURE"
    )

    # Not yet valid
    assert (
        gate.evaluate(
            WriteOperationRequest(
                request_id="f2",
                tenant_id="1000",
                entity_set="A_PurchaseOrder",
                http_method="POST",
                payload=payload,
                now_epoch=500,
                approval_token=tok,
            )
        ).error_code
        == "TOKEN_NOT_YET_VALID"
    )

    # Expired
    assert (
        gate.evaluate(
            WriteOperationRequest(
                request_id="f3",
                tenant_id="1000",
                entity_set="A_PurchaseOrder",
                http_method="POST",
                payload=payload,
                now_epoch=2500,
                approval_token=tok,
            )
        ).error_code
        == "TOKEN_EXPIRED"
    )

    # Tenant mismatch
    assert (
        gate.evaluate(
            WriteOperationRequest(
                request_id="f4",
                tenant_id="2000",
                entity_set="A_PurchaseOrder",
                http_method="POST",
                payload=payload,
                now_epoch=1500,
                approval_token=tok,
            )
        ).error_code
        == "TENANT_MISMATCH"
    )

    # Operation mismatch (different method or entity)
    assert (
        gate.evaluate(
            WriteOperationRequest(
                request_id="f5",
                tenant_id="1000",
                entity_set="A_SalesOrder",
                http_method="POST",
                payload=payload,
                now_epoch=1500,
                approval_token=tok,
            )
        ).error_code
        == "OPERATION_MISMATCH"
    )

    # Payload tamper
    assert (
        gate.evaluate(
            WriteOperationRequest(
                request_id="f6",
                tenant_id="1000",
                entity_set="A_PurchaseOrder",
                http_method="POST",
                payload={"po": "9999999999"},
                now_epoch=1500,
                approval_token=tok,
            )
        ).error_code
        == "PAYLOAD_DIGEST_MISMATCH"
    )

    # Insufficient role for DELETE
    low_tok = _make_valid_token(
        token_id="APR-LOW", role="finance_manager", method="DELETE", payload=payload
    )
    assert (
        gate.evaluate(
            WriteOperationRequest(
                request_id="f7",
                tenant_id="1000",
                entity_set="A_PurchaseOrder",
                http_method="DELETE",
                payload=payload,
                now_epoch=1500,
                approval_token=low_tok,
            )
        ).error_code
        == "ROLE_INSUFFICIENT"
    )
    assert gate.verify_chain() == (True, None)


def test_custom_min_role_and_chain_tamper_detection() -> None:
    gate = CleanCoreApprovalLedger(SECRET, min_role_by_method={"POST": "cfo"})
    payload: dict[str, object] = {"x": 1}
    tok = _make_valid_token(role="finance_controller", payload=payload)
    assert (
        gate.evaluate(
            WriteOperationRequest(
                request_id="c1",
                tenant_id="1000",
                entity_set="A_PurchaseOrder",
                http_method="POST",
                payload=payload,
                now_epoch=1500,
                approval_token=tok,
            )
        ).error_code
        == "ROLE_INSUFFICIENT"
    )
    gate.evaluate(
        WriteOperationRequest(
            request_id="c2",
            tenant_id="1000",
            entity_set="A_PurchaseOrder",
            http_method="GET",
            now_epoch=1501,
        )
    )
    # Tamper payload digest in entry 1 -> hash mismatch
    gate._ledger[0] = gate._ledger[0].model_copy(update={"payload_digest": "ff" * 32})
    assert gate.verify_chain() == (False, 1)

    # Restore hash, break prev_hash link on entry 2
    gate2 = CleanCoreApprovalLedger(SECRET)
    for idx in (1, 2):
        gate2.evaluate(
            WriteOperationRequest(
                request_id=f"g{idx}",
                tenant_id="1000",
                entity_set="A_PurchaseOrder",
                http_method="GET",
                now_epoch=1500 + idx,
            )
        )
    gate2._ledger[1] = gate2._ledger[1].model_copy(update={"prev_hash": "aa" * 32})
    assert gate2.verify_chain() == (False, 2)


def _sample_gcc_invoice(
    *,
    inv_no: str = "INV-2026-0001",
    currency: str = "AED",
    buyer_tid: str | None = "100234567890003",
    supply_date: str | None = "2026-12-28",
    qr: bool = True,
    invoice_type: str = "B2B",
) -> InvoicePayload:
    return InvoicePayload(
        invoice_number=inv_no,
        invoice_type=invoice_type,  # type: ignore[arg-type]
        issue_date="2026-12-29",
        supply_date=supply_date,
        currency=currency,
        seller_name="Acme Trading LLC",
        seller_tax_id="100123456789003",
        buyer_name="Beta Corp PJSC",
        buyer_tax_id=buyer_tid,
        qr_payload_present=qr,
        subtotal=Decimal("200.00"),
        total_tax=Decimal("10.00"),
        grand_total=Decimal("210.00"),
        lines=[
            InvoiceLineItem(
                line_id="10",
                description="Advisory service",
                quantity=Decimal("2"),
                unit_price=Decimal("100.00"),
                tax_rate=Decimal("0.05"),
                net_amount=Decimal("200.00"),
                tax_amount=Decimal("10.00"),
            )
        ],
    )


def test_gcc_einvoice_valid_and_duplicate_blocked() -> None:
    guard = InvoiceComplianceGuard(profile="gcc_einvoice_baseline")
    rep1 = guard.validate(_sample_gcc_invoice())
    assert rep1.valid is True
    assert rep1.currency_precision == 2
    assert rep1.computed_grand_total == Decimal("210.00")

    rep2 = guard.validate(_sample_gcc_invoice())
    assert rep2.valid is False
    assert any(i.code == "DUPLICATE_INVOICE_NUMBER" for i in rep2.issues)


def test_gcc_b2c_and_three_decimal_currency() -> None:
    guard = InvoiceComplianceGuard(profile="gcc_einvoice_baseline")
    inv = InvoicePayload(
        invoice_number="INV-OMR-01",
        invoice_type="B2C",
        issue_date="2026-12-29",
        supply_date="2026-12-29",
        currency="OMR",
        seller_name="Muscat Retail Co",
        seller_tax_id="100123456789003",
        buyer_name="Walk-in Customer",
        qr_payload_present=True,
        subtotal=Decimal("10.000"),
        total_tax=Decimal("0.500"),
        grand_total=Decimal("10.500"),
        lines=[
            InvoiceLineItem(
                line_id="1",
                description="Hardware",
                quantity=Decimal("1"),
                unit_price=Decimal("10.000"),
                tax_rate=Decimal("0.05"),
                net_amount=Decimal("10.000"),
                tax_amount=Decimal("0.500"),
            )
        ],
    )
    rep = guard.validate(inv)
    assert rep.valid is True
    assert rep.currency_precision == 3


def test_einvoice_validation_catches_all_field_and_math_errors() -> None:
    guard = InvoiceComplianceGuard(profile="gcc_einvoice_baseline")
    bad = InvoicePayload(
        invoice_number="   ",
        invoice_type="B2B",
        issue_date="29-12-2026",
        supply_date=None,
        currency="ZZ",
        seller_name=" ",
        seller_tax_id="BAD",
        buyer_name=" ",
        buyer_tax_id="123",
        qr_payload_present=False,
        subtotal=Decimal("999.00"),
        total_tax=Decimal("99.00"),
        grand_total=Decimal("1200.00"),
        lines=[],
    )
    rep = guard.validate(bad)
    codes = {i.code for i in rep.issues}
    assert {
        "INVALID_CURRENCY",
        "MISSING_INVOICE_NUMBER",
        "INVALID_ISSUE_DATE",
        "MISSING_SELLER_NAME",
        "MISSING_BUYER_NAME",
        "INVALID_SELLER_TAX_ID",
        "INVALID_BUYER_TAX_ID",
        "MISSING_SUPPLY_DATE",
        "MISSING_QR_PAYLOAD",
        "EMPTY_LINE_ITEMS",
        "SUBTOTAL_MISMATCH",
        "TOTAL_TAX_MISMATCH",
        "GRAND_TOTAL_MISMATCH",
    }.issubset(codes)

    generic = InvoiceComplianceGuard(profile="generic_vat")
    line_bad = _sample_gcc_invoice(inv_no="INV-GEN-1")
    line_bad.lines[0].net_amount = Decimal("250.00")
    line_bad.lines[0].tax_amount = Decimal("25.00")
    rep_g = generic.validate(line_bad)
    codes_g = {i.code for i in rep_g.issues}
    assert "LINE_NET_MISMATCH" in codes_g
    assert "LINE_TAX_MISMATCH" in codes_g


@given(
    qty=st.integers(min_value=1, max_value=500),
    price_cents=st.integers(min_value=10, max_value=100000),
)
@settings(max_examples=40, deadline=None)
def test_property_decimal_reconciliation_always_valid(qty: int, price_cents: int) -> None:
    unit = (Decimal(price_cents) / Decimal(100)).quantize(Decimal("0.01"))
    net = (Decimal(qty) * unit).quantize(Decimal("0.01"))
    tax = (net * Decimal("0.05")).quantize(Decimal("0.01"), rounding="ROUND_HALF_UP")
    inv = InvoicePayload(
        invoice_number=f"P-{qty}-{price_cents}",
        issue_date="2026-12-29",
        currency="EUR",
        seller_name="Global Corp",
        seller_tax_id="DE123456789",
        buyer_name="Buyer AG",
        subtotal=net,
        total_tax=tax,
        grand_total=net + tax,
        lines=[
            InvoiceLineItem(
                line_id="1",
                description="Cloud units",
                quantity=Decimal(qty),
                unit_price=unit,
                tax_rate=Decimal("0.05"),
                net_amount=net,
                tax_amount=tax,
            )
        ],
    )
    rep = InvoiceComplianceGuard(profile="generic_vat").validate(inv, record_sequence=False)
    assert rep.valid is True
