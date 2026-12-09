"""FastAPI endpoints for governed SAP S/4HANA OData v4 querying, validation, and audit proof."""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field

from erp_odata_mcp import __version__
from erp_odata_mcp.a2a_procurement_bridge import (
    A2AGuardDecision,
    A2AProcurementGuardBridge,
    A2ASkill,
    LinkedBackendRecord,
    ProcurementOrderIntent,
    SupplierAgentCard,
    TransitiveFilterReport,
    TransitiveObjectPlaceholderFilter,
)
from erp_odata_mcp.action_card_router import ActionCardDecision, route_erp_action_card
from erp_odata_mcp.counterfactual_filter_verifier import (
    CounterfactualVerificationReport,
    verify_counterfactual_odata_filter,
)
from erp_odata_mcp.demo import run_demo_scenarios
from erp_odata_mcp.guardrails import ODataGuardrailGateway
from erp_odata_mcp.idp_scope_guard import (
    BoundScopeDecision,
    IdPScopeFilterGuard,
    SapDisambiguationPlan,
    VerifiedIdPClaims,
    disambiguate_sap_module_identifiers,
)
from erp_odata_mcp.kernels import backend_name, benchmark_kernels
from erp_odata_mcp.schema import get_entity_schema
from erp_odata_mcp.types import (
    AuditEntry,
    EntitySetSchema,
    ODataQueryParams,
    ODataQueryResponse,
    PurchaseOrderReleaseRequest,
    PurchaseOrderReleaseResponse,
    QueryValidationReport,
)


class CounterfactualVerifyRequest(BaseModel):
    entity_set: str = Field(..., min_length=1)
    candidate_filter: str = Field(..., min_length=1)
    reference_filter: str | None = None


class ActionCardRouteRequest(BaseModel):
    intent_text: str = Field(..., min_length=1)
    default_company_code: str = "1000"
    min_confidence: float = Field(default=0.45, gt=0.0, lt=1.0)
    min_margin: float = Field(default=0.12, ge=0.0, lt=1.0)


class IdPScopeBindRequest(BaseModel):
    claims: VerifiedIdPClaims
    user_odata_filter: str | None = None
    client_requested_company_codes: list[str] | None = None


class SapDisambiguateRequest(BaseModel):
    query_text: str = Field(..., min_length=1)
    candidate_chunks: list[str] = Field(default_factory=list)


class A2AProcurementRequest(BaseModel):
    card: SupplierAgentCard
    skill: A2ASkill
    granted_oauth_scopes: list[str] = Field(default_factory=list)
    intent: ProcurementOrderIntent


class TransitiveFilterRequest(BaseModel):
    primary_object_id: str = Field(..., min_length=1)
    allowed_company_codes: list[str] = Field(default_factory=list)
    allowed_projects: list[str] = Field(default_factory=lambda: ["GLOBAL"])
    linked_records: list[LinkedBackendRecord] = Field(default_factory=list)


def create_app(gateway: ODataGuardrailGateway | None = None) -> FastAPI:
    gw = gateway if gateway is not None else ODataGuardrailGateway()
    api = FastAPI(
        title="Enterprise ERP OData MCP Server",
        version=__version__,
        description="SAP S/4HANA Clean-Core OData v4 MCP Server with Schema Validation & C++20 Guardrails",
    )
    api.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @api.get("/health")
    def health() -> dict[str, str]:
        return {
            "status": "ok",
            "service": "enterprise-erp-odata-mcp-server",
            "version": __version__,
            "backend": backend_name(),
        }

    @api.get("/metrics", response_class=PlainTextResponse)
    def metrics() -> str:
        log = gw.get_audit_log()
        allowed_cnt = sum(1 for e in log if e.allowed)
        blocked_cnt = len(log) - allowed_cnt
        lines = [
            "# HELP erp_odata_calls_total Total ERP OData MCP calls audited",
            "# TYPE erp_odata_calls_total counter",
            f"erp_odata_calls_total {len(log)}",
            "# HELP erp_odata_calls_allowed_total Total allowed ERP OData calls",
            "# TYPE erp_odata_calls_allowed_total counter",
            f"erp_odata_calls_allowed_total {allowed_cnt}",
            "# HELP erp_odata_calls_blocked_total Total guardrail-blocked ERP OData calls",
            "# TYPE erp_odata_calls_blocked_total counter",
            f"erp_odata_calls_blocked_total {blocked_cnt}",
        ]
        return "\n".join(lines) + "\n"

    @api.get("/api/v1/entities", response_model=list[EntitySetSchema])
    def list_entities() -> list[EntitySetSchema]:
        return gw.list_schemas()

    @api.get("/api/v1/entities/{entity_set}", response_model=EntitySetSchema)
    def get_entity(entity_set: str) -> EntitySetSchema:
        schema = get_entity_schema(entity_set)
        if schema is None:
            raise HTTPException(status_code=404, detail=f"Unknown EntitySet: {entity_set}")
        return schema

    @api.post("/api/v1/validate", response_model=QueryValidationReport)
    def validate_query_ep(req: ODataQueryParams) -> QueryValidationReport:
        report, _ = gw.validate_query(req)
        return report

    @api.post("/api/v1/query", response_model=ODataQueryResponse)
    def execute_query_ep(req: ODataQueryParams) -> ODataQueryResponse:
        return gw.execute_query(req)

    @api.post("/api/v1/simulate-release", response_model=PurchaseOrderReleaseResponse)
    def simulate_release_ep(req: PurchaseOrderReleaseRequest) -> PurchaseOrderReleaseResponse:
        return gw.simulate_po_release(req)

    @api.get("/api/v1/audit", response_model=list[AuditEntry])
    def audit_log_ep() -> list[AuditEntry]:
        return gw.get_audit_log()

    @api.get("/api/v1/audit/verify")
    def verify_audit_ep() -> dict[str, Any]:
        return gw.verify_audit_integrity()

    @api.get("/api/v1/demo")
    def demo_ep() -> dict[str, Any]:
        return run_demo_scenarios()

    @api.get("/api/v1/bench")
    def bench_ep(num_rows: int = 20000, audit_len: int = 25000) -> dict[str, float | int | str]:
        return benchmark_kernels(num_rows=num_rows, audit_len=audit_len)

    @api.post(
        "/api/v1/verify-counterfactual",
        response_model=CounterfactualVerificationReport,
    )
    def verify_counterfactual_ep(
        req: CounterfactualVerifyRequest,
    ) -> CounterfactualVerificationReport:
        try:
            return verify_counterfactual_odata_filter(
                req.entity_set,
                req.candidate_filter,
                reference_filter=req.reference_filter,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @api.post("/api/v1/action-cards/route", response_model=ActionCardDecision)
    def route_action_card_ep(req: ActionCardRouteRequest) -> ActionCardDecision:
        try:
            return route_erp_action_card(
                req.intent_text,
                default_company_code=req.default_company_code,
                min_confidence=req.min_confidence,
                min_margin=req.min_margin,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @api.post("/api/v1/idp-scope/bind", response_model=BoundScopeDecision)
    def bind_idp_scope_ep(req: IdPScopeBindRequest) -> BoundScopeDecision:
        guard = IdPScopeFilterGuard()
        return guard.bind_query_scope(
            req.claims,
            user_odata_filter=req.user_odata_filter,
            client_requested_company_codes=req.client_requested_company_codes,
        )

    a2a_bridge = A2AProcurementGuardBridge()
    transitive_filter = TransitiveObjectPlaceholderFilter()

    @api.post("/api/v1/sap-identifiers/disambiguate", response_model=SapDisambiguationPlan)
    def disambiguate_sap_ep(req: SapDisambiguateRequest) -> SapDisambiguationPlan:
        try:
            return disambiguate_sap_module_identifiers(req.query_text, req.candidate_chunks)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @api.post("/api/v1/a2a/procurement-guard", response_model=A2AGuardDecision)
    def a2a_procurement_guard_ep(req: A2AProcurementRequest) -> A2AGuardDecision:
        return a2a_bridge.evaluate_and_commit(
            card=req.card,
            skill=req.skill,
            granted_oauth_scopes=req.granted_oauth_scopes,
            intent=req.intent,
        )

    @api.post("/api/v1/mcp/filter-transitive", response_model=TransitiveFilterReport)
    def filter_transitive_ep(req: TransitiveFilterRequest) -> TransitiveFilterReport:
        try:
            return transitive_filter.filter_linked_graph(
                primary_object_id=req.primary_object_id,
                allowed_company_codes=req.allowed_company_codes,
                allowed_projects=req.allowed_projects,
                linked_records=req.linked_records,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    return api


app = create_app()
