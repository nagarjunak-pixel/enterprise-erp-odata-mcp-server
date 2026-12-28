"""Pluggable pre-flight tax-invoice compliance validator for clean-core ERP submissions."""

from __future__ import annotations

import re
from datetime import date
from decimal import ROUND_HALF_UP, Decimal
from typing import Literal

from pydantic import BaseModel, Field

ComplianceProfile = Literal["generic_vat", "gcc_einvoice_baseline"]
InvoiceType = Literal["B2B", "B2C", "CREDIT_NOTE"]

_ISO_CURRENCY_RE = re.compile(r"^[A-Z]{3}$")
_GENERIC_TAX_ID_RE = re.compile(r"^[A-Z0-9]{8,20}$")
_GCC_TRN_RE = re.compile(r"^[0-9]{15}$")
_THREE_DECIMAL_CURRENCIES = frozenset({"BHD", "JOD", "KWD", "OMR"})


class InvoiceLineItem(BaseModel):
    """Single invoice line validated using exact Decimal arithmetic."""

    line_id: str
    description: str
    quantity: Decimal
    unit_price: Decimal
    tax_rate: Decimal
    net_amount: Decimal
    tax_amount: Decimal


class InvoicePayload(BaseModel):
    """Tax-invoice payload inspected prior to ERP submission."""

    invoice_number: str
    invoice_type: InvoiceType = "B2B"
    issue_date: str
    supply_date: str | None = None
    currency: str
    seller_name: str
    seller_tax_id: str
    buyer_name: str
    buyer_tax_id: str | None = None
    qr_payload_present: bool = False
    subtotal: Decimal
    total_tax: Decimal
    grand_total: Decimal
    lines: list[InvoiceLineItem] = Field(default_factory=list)


class InvoiceValidationIssue(BaseModel):
    """Single structured compliance violation preventing ERP submission."""

    code: str
    field: str
    message: str


class InvoiceComplianceReport(BaseModel):
    """Aggregated pre-flight result for an invoice payload."""

    valid: bool
    profile: ComplianceProfile
    invoice_number: str
    currency_precision: int
    computed_subtotal: Decimal
    computed_tax: Decimal
    computed_grand_total: Decimal
    issues: list[InvoiceValidationIssue] = Field(default_factory=list)


def _quantize_money(value: Decimal, precision: int) -> Decimal:
    step = Decimal("1").scaleb(-precision)
    return value.quantize(step, rounding=ROUND_HALF_UP)


def _parse_iso_date(raw: str) -> bool:
    try:
        date.fromisoformat(raw)
    except ValueError:
        return False
    return True


class InvoiceComplianceGuard:
    """Validates mandatory fields, tax-ID formats, duplicate sequence refs, and Decimal totals."""

    def __init__(
        self,
        profile: ComplianceProfile = "generic_vat",
        tolerance: Decimal = Decimal("0.01"),
    ) -> None:
        self._profile = profile
        self._tolerance = tolerance
        self._seen_by_seller: dict[str, set[str]] = {}

    def validate(
        self, invoice: InvoicePayload, *, record_sequence: bool = True
    ) -> InvoiceComplianceReport:
        """Run pre-flight validation against the configured profile."""
        issues: list[InvoiceValidationIssue] = []
        currency = invoice.currency.strip().upper()
        precision = 3 if currency in _THREE_DECIMAL_CURRENCIES else 2

        if not _ISO_CURRENCY_RE.match(currency):
            issues.append(
                InvoiceValidationIssue(
                    code="INVALID_CURRENCY",
                    field="currency",
                    message=f"Currency '{invoice.currency}' must be a 3-letter ISO-4217 code.",
                )
            )

        if not invoice.invoice_number.strip():
            issues.append(
                InvoiceValidationIssue(
                    code="MISSING_INVOICE_NUMBER",
                    field="invoice_number",
                    message="Invoice reference number is required.",
                )
            )

        if not _parse_iso_date(invoice.issue_date):
            issues.append(
                InvoiceValidationIssue(
                    code="INVALID_ISSUE_DATE",
                    field="issue_date",
                    message="issue_date must be a valid ISO-8601 date (YYYY-MM-DD).",
                )
            )

        if not invoice.seller_name.strip():
            issues.append(
                InvoiceValidationIssue(
                    code="MISSING_SELLER_NAME",
                    field="seller_name",
                    message="seller_name is required.",
                )
            )

        if not invoice.buyer_name.strip():
            issues.append(
                InvoiceValidationIssue(
                    code="MISSING_BUYER_NAME",
                    field="buyer_name",
                    message="buyer_name is required.",
                )
            )

        tax_re = _GCC_TRN_RE if self._profile == "gcc_einvoice_baseline" else _GENERIC_TAX_ID_RE
        seller_tid = invoice.seller_tax_id.strip().upper()
        if not tax_re.match(seller_tid):
            issues.append(
                InvoiceValidationIssue(
                    code="INVALID_SELLER_TAX_ID",
                    field="seller_tax_id",
                    message=f"seller_tax_id failed {self._profile} format validation.",
                )
            )

        if self._profile == "gcc_einvoice_baseline":
            if invoice.invoice_type == "B2B":
                buyer_tid = (invoice.buyer_tax_id or "").strip().upper()
                if not buyer_tid or not _GCC_TRN_RE.match(buyer_tid):
                    issues.append(
                        InvoiceValidationIssue(
                            code="INVALID_BUYER_TAX_ID",
                            field="buyer_tax_id",
                            message="B2B gcc_einvoice_baseline requires a 15-digit buyer_tax_id.",
                        )
                    )
            if not invoice.supply_date or not _parse_iso_date(invoice.supply_date):
                issues.append(
                    InvoiceValidationIssue(
                        code="MISSING_SUPPLY_DATE",
                        field="supply_date",
                        message="gcc_einvoice_baseline requires a valid ISO-8601 supply_date.",
                    )
                )
            if not invoice.qr_payload_present:
                issues.append(
                    InvoiceValidationIssue(
                        code="MISSING_QR_PAYLOAD",
                        field="qr_payload_present",
                        message="gcc_einvoice_baseline requires TLV/base64 QR readiness.",
                    )
                )

        if not invoice.lines:
            issues.append(
                InvoiceValidationIssue(
                    code="EMPTY_LINE_ITEMS",
                    field="lines",
                    message="At least one invoice line item is required.",
                )
            )

        computed_subtotal = Decimal("0")
        computed_tax = Decimal("0")
        for line in invoice.lines:
            expected_net = _quantize_money(line.quantity * line.unit_price, precision)
            if abs(line.net_amount - expected_net) > self._tolerance:
                issues.append(
                    InvoiceValidationIssue(
                        code="LINE_NET_MISMATCH",
                        field=f"lines[{line.line_id}].net_amount",
                        message=f"Expected net {expected_net}, got {line.net_amount}.",
                    )
                )
            expected_tax = _quantize_money(expected_net * line.tax_rate, precision)
            if abs(line.tax_amount - expected_tax) > self._tolerance:
                issues.append(
                    InvoiceValidationIssue(
                        code="LINE_TAX_MISMATCH",
                        field=f"lines[{line.line_id}].tax_amount",
                        message=f"Expected tax {expected_tax}, got {line.tax_amount}.",
                    )
                )
            computed_subtotal += expected_net
            computed_tax += expected_tax

        computed_subtotal = _quantize_money(computed_subtotal, precision)
        computed_tax = _quantize_money(computed_tax, precision)
        computed_grand = _quantize_money(computed_subtotal + computed_tax, precision)

        if abs(invoice.subtotal - computed_subtotal) > self._tolerance:
            issues.append(
                InvoiceValidationIssue(
                    code="SUBTOTAL_MISMATCH",
                    field="subtotal",
                    message=f"Header subtotal {invoice.subtotal} != sum of lines {computed_subtotal}.",
                )
            )
        if abs(invoice.total_tax - computed_tax) > self._tolerance:
            issues.append(
                InvoiceValidationIssue(
                    code="TOTAL_TAX_MISMATCH",
                    field="total_tax",
                    message=f"Header total_tax {invoice.total_tax} != sum of line tax {computed_tax}.",
                )
            )
        if abs(invoice.grand_total - computed_grand) > self._tolerance:
            issues.append(
                InvoiceValidationIssue(
                    code="GRAND_TOTAL_MISMATCH",
                    field="grand_total",
                    message=f"Header grand_total {invoice.grand_total} != expected {computed_grand}.",
                )
            )

        inv_ref = invoice.invoice_number.strip()
        seen = self._seen_by_seller.setdefault(seller_tid, set())
        if inv_ref and inv_ref in seen:
            issues.append(
                InvoiceValidationIssue(
                    code="DUPLICATE_INVOICE_NUMBER",
                    field="invoice_number",
                    message=f"Duplicate invoice reference '{inv_ref}' for seller {seller_tid}.",
                )
            )

        valid = len(issues) == 0
        if valid and record_sequence and inv_ref:
            seen.add(inv_ref)

        return InvoiceComplianceReport(
            valid=valid,
            profile=self._profile,
            invoice_number=inv_ref,
            currency_precision=precision,
            computed_subtotal=computed_subtotal,
            computed_tax=computed_tax,
            computed_grand_total=computed_grand,
            issues=issues,
        )
