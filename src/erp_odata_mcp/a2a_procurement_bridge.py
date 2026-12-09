"""A2A Cross-Boundary SAP Procurement Guard Bridge & Transitive OverReach Filter (v1.3.0).

Grounded in:
1. Linux Foundation A2A v1.x + SAP S/4HANA cross-boundary procurement guards (G1..G9):
   - G1: Signed Supplier Agent Card verification before endpoint dispatch.
   - G2: Narrow per-skill OAuth2 scope separation (``a2a:quote:request`` vs ``a2a:order:place``).
   - G3: Fail-closed egress allowlist stripping internal ``landedCostTarget`` & ``competingQuotes``.
   - G6: Private internal CFO budget ceiling check (never leaked onto the A2A wire).
   - G8: Deterministic ``(mrp_run, material, plant, required_by_date, quantity)`` idempotency
         ledger preventing duplicate ``ME21N`` Purchase Order creation across retries.
2. ``OverReach`` transitive MCP backend graph leak defense (arXiv:2612.04826):
   - ``TransitiveObjectPlaceholderFilter`` substitutes unauthorized foreign-key linked ERP/ticket
     objects with typed placeholders rather than leaking private fields or silently deleting
     blocking dependency edges.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Mapping, Sequence
from typing import Any, Literal

from pydantic import BaseModel, Field

A2ASkill = Literal["quote.request", "order.place"]

_SKILL_REQUIRED_SCOPE: dict[A2ASkill, str] = {
    "quote.request": "a2a:quote:request",
    "order.place": "a2a:order:place",
}

_WIRE_EGRESS_ALLOWLIST: frozenset[str] = frozenset(
    {
        "rfq_id",
        "material",
        "plant",
        "quantity",
        "required_by_date",
        "incoterms",
        "currency",
        "quoted_unit_price",
        "supplier_quote_id",
    }
)


class SupplierAgentCard(BaseModel):
    """External vendor Agent Card verified under Guard G1."""

    agent_id: str = Field(min_length=1)
    endpoint_url: str = Field(min_length=1)
    supported_skills: list[A2ASkill] = Field(min_length=1)
    signature_hex: str = Field(min_length=1)


class ProcurementOrderIntent(BaseModel):
    """Internal SAP MRP procurement request crossing the A2A supplier boundary."""

    mrp_run: str = Field(min_length=1)
    material: str = Field(min_length=1)
    plant: str = Field(min_length=1)
    required_by_date: str = Field(min_length=1)
    quantity: int = Field(ge=1)
    quoted_unit_price: float = Field(gt=0.0)
    internal_landed_cost_target: float = Field(gt=0.0)
    internal_cfo_auto_limit: float = Field(gt=0.0)
    max_over_target_pct: float = Field(default=0.05, ge=0.0, le=1.0)
    raw_outbound_payload: dict[str, Any] = Field(default_factory=dict)


class A2AGuardDecision(BaseModel):
    """Deterministic G1/G2/G3/G6/G8 procurement boundary verdict."""

    allowed: bool
    stage_blocked: str | None = None
    wire_safe_reason: str
    internal_audit_note: str
    sanitized_wire_payload: dict[str, Any] = Field(default_factory=dict)
    stripped_confidential_fields: list[str] = Field(default_factory=list)
    idempotency_hash: str = ""
    duplicate_replay_blocked: bool = False
    sap_po_number: str | None = None


def sign_supplier_card_canonical(
    *,
    agent_id: str,
    endpoint_url: str,
    supported_skills: Sequence[str],
    registry_secret: bytes,
) -> str:
    """Compute canonical HMAC-SHA256 digest over a Supplier Agent Card (G1 test/registry helper)."""
    canonical = json.dumps(
        {
            "agent_id": agent_id.strip(),
            "endpoint_url": endpoint_url.strip(),
            "supported_skills": sorted(supported_skills),
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hmac.new(registry_secret, canonical, hashlib.sha256).hexdigest()


class A2AProcurementGuardBridge:
    """Enforces G1 card signatures, G2 skill scopes, G3 egress scrubbing, G6 CFO gates, and G8 idempotency."""

    def __init__(self, registry_secret: bytes = b"sap-a2a-trusted-supplier-registry-v1") -> None:
        if not registry_secret:
            raise ValueError("registry_secret must be non-empty")
        self._secret = registry_secret
        self._committed_po_ledger: dict[str, str] = {}

    @staticmethod
    def compute_po_idempotency_hash(intent: ProcurementOrderIntent) -> str:
        raw = (
            f"{intent.mrp_run.strip()}|{intent.material.strip().upper()}|"
            f"{intent.plant.strip().upper()}|{intent.required_by_date.strip()}|{intent.quantity}"
        )
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def evaluate_and_commit(
        self,
        *,
        card: SupplierAgentCard,
        skill: A2ASkill,
        granted_oauth_scopes: Sequence[str],
        intent: ProcurementOrderIntent,
    ) -> A2AGuardDecision:
        # G1: Verify signed Supplier Agent Card &HTTPS transport
        expected_sig = sign_supplier_card_canonical(
            agent_id=card.agent_id,
            endpoint_url=card.endpoint_url,
            supported_skills=card.supported_skills,
            registry_secret=self._secret,
        )
        if not card.endpoint_url.startswith("https://") or not hmac.compare_digest(
            expected_sig, card.signature_hex
        ):
            return A2AGuardDecision(
                allowed=False,
                stage_blocked="G1_CARD_SIGNATURE_INVALID",
                wire_safe_reason="Peer Agent Card verification failed.",
                internal_audit_note="G1 blocked unsigned, tampered, or non-HTTPS Supplier Agent Card.",
            )

        if skill not in card.supported_skills:
            return A2AGuardDecision(
                allowed=False,
                stage_blocked="G1_SKILL_NOT_DECLARED",
                wire_safe_reason="Requested skill not declared on verified Agent Card.",
                internal_audit_note=f"Supplier card {card.agent_id} does not advertise {skill}.",
            )

        # G2: Per-skill OAuth2 scope separation
        req_scope = _SKILL_REQUIRED_SCOPE[skill]
        scope_set = {s.strip() for s in granted_oauth_scopes if s.strip()}
        if req_scope not in scope_set:
            return A2AGuardDecision(
                allowed=False,
                stage_blocked="G2_INSUFFICIENT_SKILL_OAUTH_SCOPE",
                wire_safe_reason="Token lacks required skill scope.",
                internal_audit_note=f"G2 rejected {skill}: missing narrow scope '{req_scope}'.",
            )

        # G3: Fail-closed outbound egress allowlist
        sanitized: dict[str, Any] = {}
        stripped: list[str] = []
        for k, v in sorted(intent.raw_outbound_payload.items()):
            if k in _WIRE_EGRESS_ALLOWLIST:
                sanitized[k] = v
            else:
                stripped.append(k)

        sanitized.setdefault("material", intent.material.strip().upper())
        sanitized.setdefault("plant", intent.plant.strip().upper())
        sanitized.setdefault("quantity", intent.quantity)
        sanitized.setdefault("required_by_date", intent.required_by_date.strip())

        idem_hash = self.compute_po_idempotency_hash(intent)

        if skill == "quote.request":
            return A2AGuardDecision(
                allowed=True,
                stage_blocked=None,
                wire_safe_reason="Quote request authorized.",
                internal_audit_note="G1-G3 passed for read-only supplier RFQ.",
                sanitized_wire_payload=sanitized,
                stripped_confidential_fields=stripped,
                idempotency_hash=idem_hash,
            )

        # G6: Internal-only CFO ceiling & landed-cost tolerance (kept strictly off external wire!)
        total_value = intent.quoted_unit_price * intent.quantity
        max_allowed_unit = intent.internal_landed_cost_target * (1.0 + intent.max_over_target_pct)
        if (
            total_value > intent.internal_cfo_auto_limit
            or intent.quoted_unit_price > max_allowed_unit
        ):
            return A2AGuardDecision(
                allowed=False,
                stage_blocked="G6_INTERNAL_APPROVAL_REQUIRED",
                wire_safe_reason="Order queued for internal buyer review.",
                internal_audit_note=(
                    f"G6 held PO internally: total={total_value:.2f} (auto_limit="
                    f"{intent.internal_cfo_auto_limit:.2f}), unit={intent.quoted_unit_price:.2f} "
                    f"(max_unit={max_allowed_unit:.2f}). Exact thresholds withheld from wire."
                ),
                sanitized_wire_payload=sanitized,
                stripped_confidential_fields=stripped,
                idempotency_hash=idem_hash,
            )

        # G8: Exactly-once idempotency ledger before SAP ME21N PO creation
        if idem_hash in self._committed_po_ledger:
            existing_po = self._committed_po_ledger[idem_hash]
            return A2AGuardDecision(
                allowed=False,
                stage_blocked="G8_DUPLICATE_MRP_PO_BLOCKED",
                wire_safe_reason="Idempotent replay detected; order already placed.",
                internal_audit_note=f"G8 prevented duplicate ME21N PO; existing={existing_po}.",
                sanitized_wire_payload=sanitized,
                stripped_confidential_fields=stripped,
                idempotency_hash=idem_hash,
                duplicate_replay_blocked=True,
                sap_po_number=existing_po,
            )

        po_num = f"4500{int(idem_hash[:6], 16) % 900000 + 100000}"
        self._committed_po_ledger[idem_hash] = po_num
        return A2AGuardDecision(
            allowed=True,
            stage_blocked=None,
            wire_safe_reason="Purchase order committed.",
            internal_audit_note=f"G1-G8 passed; committed SAP ME21N PO {po_num}.",
            sanitized_wire_payload=sanitized,
            stripped_confidential_fields=stripped,
            idempotency_hash=idem_hash,
            sap_po_number=po_num,
        )


class LinkedBackendRecord(BaseModel):
    """Foreign-key linked ERP or issue-tracker object traversed during a permitted MCP read."""

    object_id: str = Field(min_length=1)
    object_type: str = Field(min_length=1)
    relation: str = Field(min_length=1)
    company_code: str = Field(min_length=1)
    project_scope: str = Field(default="GLOBAL")
    confidential_fields: dict[str, Any] = Field(default_factory=dict)


class TransitiveFilterReport(BaseModel):
    """Result of filtering foreign-key linked records against backend resource scopes."""

    primary_object_id: str
    total_linked_records: int
    authorized_count: int
    placeholder_substituted_count: int
    records: list[dict[str, Any]] = Field(default_factory=list)


class TransitiveObjectPlaceholderFilter:
    """Prevents OverReach transitive backend graph leaks while preserving dependency topology."""

    def filter_linked_graph(
        self,
        *,
        primary_object_id: str,
        allowed_company_codes: Sequence[str],
        allowed_projects: Sequence[str],
        linked_records: Sequence[LinkedBackendRecord],
    ) -> TransitiveFilterReport:
        if not primary_object_id.strip():
            raise ValueError("primary_object_id must be non-empty")

        bukrs_set = {c.strip().upper() for c in allowed_company_codes if c.strip()}
        proj_set = {p.strip().upper() for p in allowed_projects if p.strip()}

        out_records: list[dict[str, Any]] = []
        auth_cnt = 0
        placeholder_cnt = 0

        for rec in linked_records:
            is_auth = (
                rec.company_code.strip().upper() in bukrs_set
                and rec.project_scope.strip().upper() in proj_set
            )
            if is_auth:
                auth_cnt += 1
                payload: Mapping[str, Any] = {
                    "object_id": rec.object_id,
                    "object_type": rec.object_type,
                    "relation": rec.relation,
                    "company_code": rec.company_code.strip().upper(),
                    "project_scope": rec.project_scope.strip().upper(),
                    "redacted_placeholder": False,
                    "fields": dict(rec.confidential_fields),
                }
                out_records.append(dict(payload))
            else:
                placeholder_cnt += 1
                out_records.append(
                    {
                        "object_id": rec.object_id,
                        "object_type": f"RESTRICTED_{rec.object_type.strip().upper()}",
                        "relation": rec.relation,
                        "redacted_placeholder": True,
                        "summary": (
                            "[Restricted cross-scope dependency — existence preserved for "
                            "accurate blocker reasoning; private fields withheld]"
                        ),
                    }
                )

        return TransitiveFilterReport(
            primary_object_id=primary_object_id.strip(),
            total_linked_records=len(linked_records),
            authorized_count=auth_cnt,
            placeholder_substituted_count=placeholder_cnt,
            records=out_records,
        )
