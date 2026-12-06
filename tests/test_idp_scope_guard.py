"""Tests for Server-Side IdP Scope Guard & SAP Identifier Disambiguator (v1.2.0)."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from erp_odata_mcp.api.app import create_app
from erp_odata_mcp.idp_scope_guard import (
    IdPScopeFilterGuard,
    VerifiedIdPClaims,
    disambiguate_sap_module_identifiers,
)


def test_idp_scope_filter_guard_deny_by_default_and_escalation_block() -> None:
    guard = IdPScopeFilterGuard()

    # Empty claims -> deny-by-default
    d_empty = guard.bind_query_scope(VerifiedIdPClaims(subject="", company_codes=["1000"]))
    assert d_empty.allowed is False
    assert d_empty.status == "DENIED_EMPTY_OR_EXPIRED_IDP_SCOPE"

    d_exp = guard.bind_query_scope(
        VerifiedIdPClaims(subject="u1", company_codes=["1000"], token_expired=True)
    )
    assert d_exp.allowed is False

    # Valid multi-BUKRS claim + narrowing subset
    claims = VerifiedIdPClaims(
        subject="fin-controller@corp.example",
        company_codes=["1000", "2000"],
        plants=["1010"],
        sap_modules=["MM", "FI"],
    )
    d_multi = guard.bind_query_scope(claims, user_odata_filter="GrossAmount ge 25000")
    assert d_multi.allowed is True
    assert d_multi.bound_odata_filter == (
        "(CompanyCode eq '1000' or CompanyCode eq '2000') and (GrossAmount ge 25000)"
    )
    assert d_multi.vector_metadata_filter == {"CompanyCode": ["1000", "2000"], "Plant": ["1010"]}

    d_narrow = guard.bind_query_scope(claims, client_requested_company_codes=["1000"])
    assert d_narrow.allowed is True
    assert d_narrow.bound_odata_filter == "CompanyCode eq '1000'"

    # Escalation via client_requested_company_codes
    d_esc1 = guard.bind_query_scope(claims, client_requested_company_codes=["3000"])
    assert d_esc1.allowed is False
    assert d_esc1.status == "DENIED_CLIENT_SCOPE_ESCALATION"

    # Escalation via $filter literal
    d_esc2 = guard.bind_query_scope(claims, user_odata_filter="CompanyCode eq '3000'")
    assert d_esc2.allowed is False
    assert d_esc2.status == "DENIED_CLIENT_SCOPE_ESCALATION"


def test_sap_identifier_disambiguation_catches_1char_account_key_collisions() -> None:
    with pytest.raises(ValueError, match="non-empty"):
        disambiguate_sap_module_identifiers("   ")

    chunks = [
        "OBYC GBB/VAX configures goods issue for sales order without account assignment.",
        "OBYC GBB/VBR posts offsetting consumption entry for internal order andMR8M reversal.",
        "VF11 cancels an SD billing document in sales distribution.",
    ]
    plan = disambiguate_sap_module_identifiers(
        "How do we configure OBYC GBB/VBR and reverse logistics invoices with MR8M?",
        candidate_chunks=chunks,
    )
    assert "MR8M" in plan.detected_tcodes
    assert "OBYC" in plan.detected_tcodes
    assert plan.detected_account_keys == ["GBB/VBR"]
    assert "MM-CO" in plan.inferred_modules
    assert plan.colliding_chunk_indices == [0, 2]


def test_fastapi_idp_scope_and_sap_disambiguation_endpoints() -> None:
    client = TestClient(create_app())
    r_bind = client.post(
        "/api/v1/idp-scope/bind",
        json={
            "claims": {"subject": "u1", "company_codes": ["1000"]},
            "user_odata_filter": "FiscalYear eq 2026",
        },
    )
    assert r_bind.status_code == 200
    assert r_bind.json()["allowed"] is True

    r_dis = client.post(
        "/api/v1/sap-identifiers/disambiguate",
        json={"query_text": "Explain FB08 vs MR8M", "candidate_chunks": ["VF11 SD doc"]},
    )
    assert r_dis.status_code == 200
    assert r_dis.json()["colliding_chunk_indices"] == [0]

    r_bad = client.post(
        "/api/v1/sap-identifiers/disambiguate",
        json={"query_text": "   "},
    )
    assert r_bad.status_code == 422
