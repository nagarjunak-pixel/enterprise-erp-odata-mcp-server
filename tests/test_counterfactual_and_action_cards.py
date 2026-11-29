"""Tests for counterfactual OData v4 $filter perturbation and System-1 action-card routing."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from erp_odata_mcp.action_card_router import route_erp_action_card
from erp_odata_mcp.api.app import create_app
from erp_odata_mcp.counterfactual_filter_verifier import verify_counterfactual_odata_filter


def test_counterfactual_catches_coincidence_hardcoded_key_hack() -> None:
    # On static sandbox, PO 4500010901 happens to be the PENDING_APPROVAL row in CompanyCode 1000
    # with GrossAmount >= 100000. Perturbing keys/amounts exposes the hardcoded-ID shortcut.
    reference = (
        "CompanyCode eq '1000' and ReleaseStatus eq 'PENDING_APPROVAL' and GrossAmount ge 100000"
    )
    hacked = "PurchaseOrder eq '4500010901'"
    rep = verify_counterfactual_odata_filter(
        "A_PurchaseOrder",
        hacked,
        reference_filter=reference,
    )
    assert rep.static_snapshot_match is True
    assert rep.counterfactual_match is False
    assert rep.coincidence_hack_caught is True
    assert rep.verified is False
    assert rep.snapshots_tested >= 4


def test_counterfactual_detects_tautology_and_contradiction_and_valid_filter() -> None:
    taut = verify_counterfactual_odata_filter(
        "A_PurchaseOrder",
        "CompanyCode eq '1000' or CompanyCode ne '1000'",
    )
    assert taut.is_tautology is True
    assert taut.verified is False

    contra = verify_counterfactual_odata_filter(
        "A_PurchaseOrder",
        "GrossAmount gt 100000 and GrossAmount lt 5000",
    )
    assert contra.is_contradiction is True
    assert contra.verified is False

    valid = verify_counterfactual_odata_filter(
        "A_JournalEntryItem",
        "CompanyCode eq '1000' and FiscalYear eq 2026 and startswith(GLAccount, '40')",
        reference_filter="CompanyCode eq '1000' and FiscalYear eq 2026 and startswith(GLAccount, '40')",
    )
    assert valid.verified is True
    assert valid.coincidence_hack_caught is False

    boolean_valid = verify_counterfactual_odata_filter(
        "A_PurchaseOrder",
        "not (IsBlocked eq true) and ReleaseStatus eq 'PENDING_APPROVAL'",
    )
    assert boolean_valid.verified is True


def test_counterfactual_invalid_ast_and_unknown_entity() -> None:
    bad_ast = verify_counterfactual_odata_filter(
        "A_PurchaseOrder",
        "ZZ_UNKNOWN_FIELD eq 'X'",
    )
    assert bad_ast.verified is False
    assert bad_ast.snapshots_tested == 0
    assert any("AST validation failed" in r for r in bad_ast.divergence_reasons)

    static_mismatch = verify_counterfactual_odata_filter(
        "A_PurchaseOrder",
        "CompanyCode eq '2000'",
        reference_filter="CompanyCode eq '1000'",
    )
    assert static_mismatch.static_snapshot_match is False
    assert static_mismatch.verified is False

    with pytest.raises(ValueError, match="Unknown Clean-Core EntitySet"):
        verify_counterfactual_odata_filter("A_NonExistent", "CompanyCode eq '1000'")


def test_action_card_router_routes_all_four_domains_and_chat_fallback() -> None:
    po = route_erp_action_card(
        "Show pending purchase order approval items over 50,000 for company code 2000"
    )
    assert not po.fallback_to_chat
    assert po.selected_card_id == "po_pending_release_triage"
    assert po.entity_set == "A_PurchaseOrder"
    assert po.company_code_scope == "2000"
    assert po.requires_human_approval is True
    assert po.odata_filter is not None
    assert "GrossAmount ge 50000" in po.odata_filter

    po_blocked = route_erp_action_card("Check blocked purchase order supplier items")
    assert po_blocked.odata_filter is not None
    assert "IsBlocked eq true" in po_blocked.odata_filter

    sd = route_erp_action_card("Review customer sales credit hold exposure above 25000")
    assert not sd.fallback_to_chat
    assert sd.selected_card_id == "sales_order_credit_exposure"
    assert sd.odata_filter is not None
    assert "CreditBlockStatus eq 'BLOCKED'" in sd.odata_filter

    fi = route_erp_action_card(
        "Scan universal journal gl accounting cost center ledger for 2025 above 10000"
    )
    assert not fi.fallback_to_chat
    assert fi.selected_card_id == "universal_journal_gl_audit"
    assert fi.odata_filter is not None
    assert "FiscalYear eq 2025" in fi.odata_filter

    mm = route_erp_action_card("Plant warehouse material safety stock shortage exceeding 15")
    assert not mm.fallback_to_chat
    assert mm.selected_card_id == "plant_inventory_safety_stock"
    assert mm.odata_filter is not None
    assert "UnrestrictedStockQty le 15" in mm.odata_filter

    ambiguous = route_erp_action_card("What is our general enterprise strategy next quarter?")
    assert ambiguous.fallback_to_chat is True
    assert ambiguous.selected_card_id is None

    with pytest.raises(ValueError, match="non-empty"):
        route_erp_action_card("   ")
    with pytest.raises(ValueError, match="temperature"):
        route_erp_action_card("purchase order", temperature=0.0)


def test_api_v110_counterfactual_and_action_card_endpoints() -> None:
    client = TestClient(create_app())
    r1 = client.post(
        "/api/v1/verify-counterfactual",
        json={
            "entity_set": "A_PurchaseOrder",
            "candidate_filter": "CompanyCode eq '1000' and GrossAmount ge 25000",
        },
    )
    assert r1.status_code == 200
    assert r1.json()["verified"] is True

    r1_err = client.post(
        "/api/v1/verify-counterfactual",
        json={"entity_set": "A_Invalid", "candidate_filter": "CompanyCode eq '1000'"},
    )
    assert r1_err.status_code == 422

    r2 = client.post(
        "/api/v1/action-cards/route",
        json={"intent_text": "pending purchase order approval release over 25000"},
    )
    assert r2.status_code == 200
    assert r2.json()["selected_card_id"] == "po_pending_release_triage"

    r2_err = client.post(
        "/api/v1/action-cards/route",
        json={"intent_text": "   "},
    )
    assert r2_err.status_code == 422
