"""System-1 UI-to-DB OData v4 action-card autocomplete router with chat fallback.

Maps low-latency natural-language ERP intents into typed, non-colliding SAP S/4HANA
Clean-Core OData v4 action cards instead of unconstrained free-form generation.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass

from pydantic import BaseModel, Field

_TOKEN_RE = re.compile(r"[a-z0-9_]+")
_AMOUNT_RE = re.compile(
    r"(?:above|over|exceeding|ge|>=|>|\$|eur|usd|gbp)\s*([0-9][0-9,]*(?:\.[0-9]+)?)", re.IGNORECASE
)
_YEAR_RE = re.compile(r"\b(202[0-9])\b")
_BUKRS_RE = re.compile(r"\b(?:company\s*code|bukrs|entity)\s*([0-9]{4})\b", re.IGNORECASE)


@dataclass(frozen=True)
class _CardSpec:
    card_id: str
    title: str
    entity_set: str
    select_fields: tuple[str, ...]
    keywords: tuple[str, ...]
    requires_human_approval: bool


_ACTION_CARDS: tuple[_CardSpec, ...] = (
    _CardSpec(
        card_id="po_pending_release_triage",
        title="Purchase Order Release & 3-Way Match Triage",
        entity_set="A_PurchaseOrder",
        select_fields=(
            "PurchaseOrder",
            "CompanyCode",
            "Supplier",
            "GrossAmount",
            "Currency",
            "ReleaseStatus",
            "ThreeWayMatchStatus",
        ),
        keywords=(
            "purchase",
            "order",
            "po",
            "release",
            "approval",
            "pending",
            "supplier",
            "procurement",
            "match",
            "variance",
            "blocked",
        ),
        requires_human_approval=True,
    ),
    _CardSpec(
        card_id="sales_order_credit_exposure",
        title="Sales Order Credit-Block & Delivery Exposure",
        entity_set="A_SalesOrder",
        select_fields=(
            "SalesOrder",
            "CompanyCode",
            "SoldToParty",
            "NetAmount",
            "Currency",
            "CreditBlockStatus",
            "DeliveryStatus",
        ),
        keywords=(
            "sales",
            "credit",
            "customer",
            "delivery",
            "receivable",
            "hold",
            "otc",
            "sold",
        ),
        requires_human_approval=False,
    ),
    _CardSpec(
        card_id="universal_journal_gl_audit",
        title="Universal Journal (ACDOCA) GL & Cost-Center Scan",
        entity_set="A_JournalEntryItem",
        select_fields=(
            "AccountingDocument",
            "CompanyCode",
            "FiscalYear",
            "GLAccount",
            "CostCenter",
            "DebitCreditCode",
            "AmountInCompanyCodeCurrency",
        ),
        keywords=(
            "journal",
            "ledger",
            "acdoca",
            "gl",
            "accounting",
            "fiscal",
            "cost",
            "center",
            "debit",
            "posting",
        ),
        requires_human_approval=False,
    ),
    _CardSpec(
        card_id="plant_inventory_safety_stock",
        title="Plant & Storage Location Safety-Stock Check",
        entity_set="A_MaterialStock",
        select_fields=(
            "Material",
            "CompanyCode",
            "Plant",
            "StorageLocation",
            "UnrestrictedStockQty",
            "SafetyStockQty",
            "BaseUnit",
        ),
        keywords=(
            "inventory",
            "stock",
            "material",
            "plant",
            "warehouse",
            "safety",
            "shortage",
            "unrestricted",
        ),
        requires_human_approval=False,
    ),
)


class ActionCardCandidate(BaseModel):
    """Scored candidate OData v4 action card."""

    card_id: str
    title: str
    entity_set: str
    probability: float


class ActionCardDecision(BaseModel):
    """Bounded System-1 routing output with typed OData v4 parameters or chat fallback."""

    intent_text: str
    fallback_to_chat: bool
    selected_card_id: str | None
    title: str | None
    entity_set: str | None
    odata_select: list[str] = Field(default_factory=list)
    odata_filter: str | None = None
    company_code_scope: str
    confidence: float
    top2_margin: float
    requires_human_approval: bool
    candidates: list[ActionCardCandidate]


def _extract_odata_filter(card_id: str, text: str, company_code: str) -> str:
    clauses = [f"CompanyCode eq '{company_code}'"]
    amt_match = _AMOUNT_RE.search(text)
    threshold = float(amt_match.group(1).replace(",", "")) if amt_match else None

    if card_id == "po_pending_release_triage":
        if "blocked" in text.lower():
            clauses.append("IsBlocked eq true")
        elif "pending" in text.lower() or "release" in text.lower() or "approval" in text.lower():
            clauses.append("ReleaseStatus eq 'PENDING_APPROVAL'")
        if threshold is not None:
            clauses.append(f"GrossAmount ge {threshold:g}")
    elif card_id == "sales_order_credit_exposure":
        if "credit" in text.lower() or "hold" in text.lower() or "block" in text.lower():
            clauses.append("CreditBlockStatus eq 'BLOCKED'")
        if threshold is not None:
            clauses.append(f"NetAmount ge {threshold:g}")
    elif card_id == "universal_journal_gl_audit":
        yr_match = _YEAR_RE.search(text)
        year = int(yr_match.group(1)) if yr_match else 2026
        clauses.append(f"FiscalYear eq {year}")
        if threshold is not None:
            clauses.append(f"AmountInCompanyCodeCurrency ge {threshold:g}")
    elif card_id == "plant_inventory_safety_stock" and threshold is not None:
        clauses.append(f"UnrestrictedStockQty le {int(threshold)}")

    return " and ".join(clauses)


def route_erp_action_card(
    intent_text: str,
    *,
    default_company_code: str = "1000",
    min_confidence: float = 0.45,
    min_margin: float = 0.12,
    temperature: float = 0.65,
) -> ActionCardDecision:
    """Route an ERP user utterance into a non-colliding typed OData v4 action card."""
    cleaned = intent_text.strip()
    if not cleaned:
        raise ValueError("intent_text must be non-empty")
    if temperature <= 0.0:
        raise ValueError("temperature must be > 0")

    tokens = set(_TOKEN_RE.findall(cleaned.lower()))
    bukrs_match = _BUKRS_RE.search(cleaned)
    company_code = bukrs_match.group(1) if bukrs_match else default_company_code

    raw_logits: list[float] = []
    for spec in _ACTION_CARDS:
        hits = sum(1 for kw in spec.keywords if kw in tokens)
        coverage = hits / math.sqrt(len(spec.keywords))
        raw_logits.append(coverage / temperature)

    max_logit = max(raw_logits)
    exps = [math.exp(x - max_logit) for x in raw_logits]
    denom = sum(exps)
    probs = [x / denom for x in exps]

    ranked = sorted(range(len(_ACTION_CARDS)), key=lambda i: (-probs[i], i))
    best_idx = ranked[0]
    runner_idx = ranked[1]
    best_prob = probs[best_idx]
    margin = best_prob - probs[runner_idx]

    has_any_lexical_signal = max(raw_logits) > 0.0
    fallback = (not has_any_lexical_signal) or (best_prob < min_confidence) or (margin < min_margin)

    candidates = [
        ActionCardCandidate(
            card_id=_ACTION_CARDS[i].card_id,
            title=_ACTION_CARDS[i].title,
            entity_set=_ACTION_CARDS[i].entity_set,
            probability=round(probs[i], 6),
        )
        for i in ranked
    ]

    if fallback:
        return ActionCardDecision(
            intent_text=cleaned,
            fallback_to_chat=True,
            selected_card_id=None,
            title=None,
            entity_set=None,
            odata_select=[],
            odata_filter=None,
            company_code_scope=company_code,
            confidence=round(best_prob, 6),
            top2_margin=round(margin, 6),
            requires_human_approval=False,
            candidates=candidates,
        )

    chosen = _ACTION_CARDS[best_idx]
    return ActionCardDecision(
        intent_text=cleaned,
        fallback_to_chat=False,
        selected_card_id=chosen.card_id,
        title=chosen.title,
        entity_set=chosen.entity_set,
        odata_select=list(chosen.select_fields),
        odata_filter=_extract_odata_filter(chosen.card_id, cleaned, company_code),
        company_code_scope=company_code,
        confidence=round(best_prob, 6),
        top2_margin=round(margin, 6),
        requires_human_approval=chosen.requires_human_approval,
        candidates=candidates,
    )
