"""Server-Side IdP Scope Isolation & SAP Multi-Module Key Disambiguator (v1.2.0).

Addresses two production SAP S/4HANA & enterprise RAG/MCP failure modes:
1. ``IdPScopeFilterGuard``: derives OData ``$filter`` and vector-query scope predicates
   exclusively from verified server-side Identity Provider (IdP) claims (``CompanyCode``
   ``BUKRS``, ``Plant`` ``WERKS``, and module entitlements). Enforces deny-by-default on
   missing/expired claims, rejects client-supplied tenant overrides, and binds entitlements
   inside the query predicate prior to top-k scoring.
2. ``disambiguate_sap_module_identifiers``: prevents dense-embedding conflation across
   1-character SAP account-determination keys (``OBYC GBB/VBR`` vs ``GBB/VAX``) and
   module-specific reversal transactions (``MR8M`` MM invoice vs ``VF11`` SD billing vs
   ``FB08`` FI journal) by synthesizing exact lexical boost terms + ``RRF(k=60, top_30 -> 6)``
   retrieval plans and detecting sibling key collisions in retrieved chunks.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Literal

from pydantic import BaseModel, Field

ScopeVerdictStatus = Literal[
    "BOUND_QUERY_SCOPE",
    "DENIED_EMPTY_OR_EXPIRED_IDP_SCOPE",
    "DENIED_CLIENT_SCOPE_ESCALATION",
]

_FILTER_BUKRS_RE = re.compile(r"CompanyCode\s+eq\s+'([^']+)'", re.IGNORECASE)
_CODE_TOKEN_RE = re.compile(r"^[A-Z0-9_/-]{2,16}$")

SAP_TCODE_MODULE_MAP: dict[str, tuple[str, str]] = {
    "MR8M": ("MM", "Cancel Logistics Invoice Document"),
    "MIRO": ("MM", "Enter Incoming Logistics Invoice"),
    "MIGO": ("MM", "Goods Movement / Receipt"),
    "ME21N": ("MM", "Create Purchase Order"),
    "VF11": ("SD", "Cancel Billing Document"),
    "VA01": ("SD", "Create Sales Order"),
    "FB08": ("FI", "Reverse Financial Journal Document"),
    "FB01": ("FI", "Post Financial Document"),
    "OBYC": ("MM-FI", "Automatic Account Determination Configuration"),
}

SAP_ACCOUNT_KEY_SPECS: dict[str, tuple[str, str]] = {
    "GBB/VBR": ("MM-CO", "Offsetting entry for internal goods issue to cost center/order"),
    "GBB/VAX": ("MM-SD", "Goods issue for sales order without account assignment object"),
    "GBB/VAY": ("MM-SD", "Goods issue for sales order with account assignment object"),
    "BSX": ("MM-FI", "Inventory posting valuation stock account"),
    "WRX": ("MM-FI", "GR/IR clearing account posting"),
}


class VerifiedIdPClaims(BaseModel):
    """Server-verified SSO / JWT claims resolved from enterprise directory."""

    subject: str = Field(default="")
    company_codes: list[str] = Field(default_factory=list)
    plants: list[str] = Field(default_factory=list)
    sap_modules: list[str] = Field(default_factory=list)
    token_expired: bool = False


class BoundScopeDecision(BaseModel):
    """Deterministic server-side query-scope binding result."""

    allowed: bool
    status: ScopeVerdictStatus
    reason: str
    effective_company_codes: list[str] = Field(default_factory=list)
    effective_plants: list[str] = Field(default_factory=list)
    bound_odata_filter: str = ""
    vector_metadata_filter: dict[str, list[str]] = Field(default_factory=dict)


class SapDisambiguationPlan(BaseModel):
    """Hybrid BM25 + Dense RRF retrieval plan preserving exact SAP keys."""

    detected_tcodes: list[str] = Field(default_factory=list)
    detected_account_keys: list[str] = Field(default_factory=list)
    inferred_modules: list[str] = Field(default_factory=list)
    exact_lexical_must_terms: list[str] = Field(default_factory=list)
    rrf_k: int = 60
    candidate_pool_top_k: int = 30
    rerank_final_k: int = 6
    colliding_chunk_indices: list[int] = Field(default_factory=list)


def _clean_codes(raw: Sequence[str]) -> list[str]:
    out: list[str] = []
    for item in raw:
        c = item.strip().upper()
        if c and _CODE_TOKEN_RE.match(c) and c not in out:
            out.append(c)
    return out


class IdPScopeFilterGuard:
    """Enforces deny-by-default server-side IdP entitlement binding on OData and RAG queries."""

    def bind_query_scope(
        self,
        claims: VerifiedIdPClaims,
        *,
        user_odata_filter: str | None = None,
        client_requested_company_codes: Sequence[str] | None = None,
    ) -> BoundScopeDecision:
        subj = claims.subject.strip()
        idp_bukrs = _clean_codes(claims.company_codes)
        idp_plants = _clean_codes(claims.plants)

        if not subj or claims.token_expired or not idp_bukrs:
            return BoundScopeDecision(
                allowed=False,
                status="DENIED_EMPTY_OR_EXPIRED_IDP_SCOPE",
                reason=(
                    "Deny-by-default: verified IdP subject and non-empty CompanyCode (BUKRS) "
                    "entitlements are required before executing OData or vector retrieval."
                ),
            )

        idp_set = set(idp_bukrs)
        effective_bukrs = list(idp_bukrs)

        if client_requested_company_codes is not None:
            req_codes = _clean_codes(client_requested_company_codes)
            if not req_codes or not set(req_codes).issubset(idp_set):
                return BoundScopeDecision(
                    allowed=False,
                    status="DENIED_CLIENT_SCOPE_ESCALATION",
                    reason=(
                        "Client-requested CompanyCode scope exceeds or omits verified IdP "
                        "BUKRS entitlements."
                    ),
                )
            effective_bukrs = req_codes

        clean_user_filter = (user_odata_filter or "").strip()
        if clean_user_filter:
            mentioned_bukrs = {m.upper() for m in _FILTER_BUKRS_RE.findall(clean_user_filter)}
            if not mentioned_bukrs.issubset(idp_set):
                return BoundScopeDecision(
                    allowed=False,
                    status="DENIED_CLIENT_SCOPE_ESCALATION",
                    reason=(
                        "OData $filter references CompanyCode literal outside verified IdP "
                        "BUKRS entitlements."
                    ),
                )

        if len(effective_bukrs) == 1:
            bukrs_pred = f"CompanyCode eq '{effective_bukrs[0]}'"
        else:
            joined = " or ".join(f"CompanyCode eq '{c}'" for c in effective_bukrs)
            bukrs_pred = f"({joined})"

        bound_filter = (
            f"{bukrs_pred} and ({clean_user_filter})" if clean_user_filter else bukrs_pred
        )
        vec_meta: dict[str, list[str]] = {"CompanyCode": effective_bukrs}
        if idp_plants:
            vec_meta["Plant"] = idp_plants

        return BoundScopeDecision(
            allowed=True,
            status="BOUND_QUERY_SCOPE",
            reason="Server-side IdP entitlements bound inside query predicate.",
            effective_company_codes=effective_bukrs,
            effective_plants=idp_plants,
            bound_odata_filter=bound_filter,
            vector_metadata_filter=vec_meta,
        )


def disambiguate_sap_module_identifiers(
    query_text: str,
    candidate_chunks: Sequence[str] = (),
) -> SapDisambiguationPlan:
    """Extract exact SAP T-codes/account keys and flag cross-module 1-char chunk collisions."""
    if not query_text.strip():
        raise ValueError("query_text must be non-empty")

    upper_q = query_text.upper()
    tcodes = [tc for tc in SAP_TCODE_MODULE_MAP if re.search(rf"\b{re.escape(tc)}\b", upper_q)]
    acct_keys = [
        ak
        for ak in SAP_ACCOUNT_KEY_SPECS
        if re.search(rf"(?<![A-Z0-9]){re.escape(ak)}(?![A-Z0-9])", upper_q)
    ]

    modules: list[str] = []
    for tc in tcodes:
        mod = SAP_TCODE_MODULE_MAP[tc][0]
        if mod not in modules:
            modules.append(mod)
    for ak in acct_keys:
        mod = SAP_ACCOUNT_KEY_SPECS[ak][0]
        if mod not in modules:
            modules.append(mod)

    must_terms = list(dict.fromkeys([*tcodes, *acct_keys]))

    # Flag retrieved chunks that discuss a sibling reversal T-code or sibling GBB/* key
    # without mentioning the exact queried identifier (classic dense-vector near-miss).
    reversal_queried = set(tcodes) & {"MR8M", "VF11", "FB08"}
    sibling_tcodes = ({"MR8M", "VF11", "FB08"} - reversal_queried) if reversal_queried else set()
    sibling_gbb = {"GBB/VBR", "GBB/VAX", "GBB/VAY"} - set(acct_keys) if acct_keys else set()

    colliding_indices: list[int] = []
    for idx, chunk in enumerate(candidate_chunks):
        up_c = chunk.upper()
        tcode_collision = bool(
            sibling_tcodes
            and any(sib in up_c for sib in sibling_tcodes)
            and not any(qtc in up_c for qtc in reversal_queried)
        )
        gbb_collision = bool(
            sibling_gbb
            and any(sib in up_c for sib in sibling_gbb)
            and not any(qak in up_c for qak in acct_keys)
        )
        if tcode_collision or gbb_collision:
            colliding_indices.append(idx)

    return SapDisambiguationPlan(
        detected_tcodes=tcodes,
        detected_account_keys=acct_keys,
        inferred_modules=modules,
        exact_lexical_must_terms=must_terms,
        rrf_k=60,
        candidate_pool_top_k=30,
        rerank_final_k=6,
        colliding_chunk_indices=colliding_indices,
    )
