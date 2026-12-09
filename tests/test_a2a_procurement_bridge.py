"""Tests for A2A Cross-Boundary Procurement Guards & Transitive OverReach Filter (v1.3.0)."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from erp_odata_mcp.a2a_procurement_bridge import (
    A2AProcurementGuardBridge,
    LinkedBackendRecord,
    ProcurementOrderIntent,
    SupplierAgentCard,
    TransitiveObjectPlaceholderFilter,
    sign_supplier_card_canonical,
)
from erp_odata_mcp.api.app import create_app


def _make_signed_card(
    secret: bytes = b"sap-a2a-trusted-supplier-registry-v1",
    skills: list[str] | None = None,
    url: str = "https://supplier.partner.example/a2a",
) -> SupplierAgentCard:
    sk = skills or ["quote.request", "order.place"]
    sig = sign_supplier_card_canonical(
        agent_id="vendor-bosch-01",
        endpoint_url=url,
        supported_skills=sk,
        registry_secret=secret,
    )
    return SupplierAgentCard(
        agent_id="vendor-bosch-01",
        endpoint_url=url,
        supported_skills=sk,  # type: ignore[arg-type]
        signature_hex=sig,
    )


def _sample_intent(unit_price: float = 100.0, qty: int = 50) -> ProcurementOrderIntent:
    return ProcurementOrderIntent(
        mrp_run="MRP-2026-12-09A",
        material="mat-9901",
        plant="1010",
        required_by_date="2026-12-20",
        quantity=qty,
        quoted_unit_price=unit_price,
        internal_landed_cost_target=98.0,
        internal_cfo_auto_limit=10_000.0,
        max_over_target_pct=0.05,
        raw_outbound_payload={
            "rfq_id": "RFQ-77",
            "currency": "USD",
            "landedCostTarget": 98.0,
            "competingQuotes": [{"vendor": "alt", "price": 97.5}],
        },
    )


def test_a2a_guards_g1_g2_g3_g6_g8_end_to_end() -> None:
    with pytest.raises(ValueError, match="registry_secret"):
        A2AProcurementGuardBridge(b"")

    bridge = A2AProcurementGuardBridge()
    card = _make_signed_card()

    # G1: Forged signature blocked
    forged = card.model_copy(update={"signature_hex": "0" * 64})
    d_g1 = bridge.evaluate_and_commit(
        card=forged,
        skill="quote.request",
        granted_oauth_scopes=["a2a:quote:request"],
        intent=_sample_intent(),
    )
    assert d_g1.allowed is False
    assert d_g1.stage_blocked == "G1_CARD_SIGNATURE_INVALID"

    # G1: Undeclared skill blocked
    quote_only_card = _make_signed_card(skills=["quote.request"])
    d_skill = bridge.evaluate_and_commit(
        card=quote_only_card,
        skill="order.place",
        granted_oauth_scopes=["a2a:order:place"],
        intent=_sample_intent(),
    )
    assert d_skill.stage_blocked == "G1_SKILL_NOT_DECLARED"

    # G2: quote:request token cannot execute order.place
    d_g2 = bridge.evaluate_and_commit(
        card=card,
        skill="order.place",
        granted_oauth_scopes=["a2a:quote:request"],
        intent=_sample_intent(),
    )
    assert d_g2.allowed is False
    assert d_g2.stage_blocked == "G2_INSUFFICIENT_SKILL_OAUTH_SCOPE"

    # G3: Quote request strips landedCostTarget & competingQuotes
    d_quote = bridge.evaluate_and_commit(
        card=card,
        skill="quote.request",
        granted_oauth_scopes=["a2a:quote:request"],
        intent=_sample_intent(),
    )
    assert d_quote.allowed is True
    assert "landedCostTarget" not in d_quote.sanitized_wire_payload
    assert set(d_quote.stripped_confidential_fields) == {"competingQuotes", "landedCostTarget"}

    # G6: Internal CFO ceiling holds order without leaking ceiling on wire
    d_g6 = bridge.evaluate_and_commit(
        card=card,
        skill="order.place",
        granted_oauth_scopes=["a2a:order:place"],
        intent=_sample_intent(unit_price=120.0, qty=100),
    )
    assert d_g6.allowed is False
    assert d_g6.stage_blocked == "G6_INTERNAL_APPROVAL_REQUIRED"
    assert "10000" not in d_g6.wire_safe_reason

    # G8: First valid order commits ME21N PO; retry with identical MRP tuple blocked
    d_ok = bridge.evaluate_and_commit(
        card=card,
        skill="order.place",
        granted_oauth_scopes=["a2a:order:place"],
        intent=_sample_intent(unit_price=100.0, qty=50),
    )
    assert d_ok.allowed is True
    assert d_ok.sap_po_number is not None

    d_dup = bridge.evaluate_and_commit(
        card=card,
        skill="order.place",
        granted_oauth_scopes=["a2a:order:place"],
        intent=_sample_intent(unit_price=100.0, qty=50),
    )
    assert d_dup.allowed is False
    assert d_dup.stage_blocked == "G8_DUPLICATE_MRP_PO_BLOCKED"
    assert d_dup.duplicate_replay_blocked is True
    assert d_dup.sap_po_number == d_ok.sap_po_number


def test_transitive_placeholder_filter_and_fastapi_routes() -> None:
    flt = TransitiveObjectPlaceholderFilter()
    with pytest.raises(ValueError, match="primary_object_id"):
        flt.filter_linked_graph(
            primary_object_id="  ",
            allowed_company_codes=["1000"],
            allowed_projects=["ALPHA"],
            linked_records=[],
        )

    rep = flt.filter_linked_graph(
        primary_object_id="PO-4500010901",
        allowed_company_codes=["1000"],
        allowed_projects=["ALPHA"],
        linked_records=[
            LinkedBackendRecord(
                object_id="GR-5001",
                object_type="GoodsReceipt",
                relation="blocks_release",
                company_code="1000",
                project_scope="ALPHA",
                confidential_fields={"vendor_note": "ok"},
            ),
            LinkedBackendRecord(
                object_id="SEC-INC-99",
                object_type="SecurityHoldTicket",
                relation="blocks_release",
                company_code="2000",
                project_scope="CLASSIFIED",
                confidential_fields={"secret_finding": "do_not_leak"},
            ),
        ],
    )
    assert rep.authorized_count == 1
    assert rep.placeholder_substituted_count == 1
    assert rep.records[1]["redacted_placeholder"] is True
    assert "do_not_leak" not in str(rep.records[1])

    client = TestClient(create_app())
    card = _make_signed_card()
    r_a2a = client.post(
        "/api/v1/a2a/procurement-guard",
        json={
            "card": card.model_dump(),
            "skill": "quote.request",
            "granted_oauth_scopes": ["a2a:quote:request"],
            "intent": _sample_intent().model_dump(),
        },
    )
    assert r_a2a.status_code == 200
    assert r_a2a.json()["allowed"] is True

    r_tr = client.post(
        "/api/v1/mcp/filter-transitive",
        json={
            "primary_object_id": "PO-1",
            "allowed_company_codes": ["1000"],
            "allowed_projects": ["GLOBAL"],
            "linked_records": [
                {
                    "object_id": "T-2",
                    "object_type": "Ticket",
                    "relation": "linked",
                    "company_code": "3000",
                    "project_scope": "PRIVATE",
                    "confidential_fields": {"iban": "secret"},
                }
            ],
        },
    )
    assert r_tr.status_code == 200
    assert r_tr.json()["placeholder_substituted_count"] == 1

    assert (
        client.post(
            "/api/v1/mcp/filter-transitive",
            json={"primary_object_id": "   ", "allowed_company_codes": ["1000"]},
        ).status_code
        == 422
    )
