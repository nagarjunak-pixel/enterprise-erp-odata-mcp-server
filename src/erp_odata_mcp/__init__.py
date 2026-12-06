"""Enterprise ERP OData v4 & SAP S/4HANA Clean-Core MCP Server with C++20 Guardrails."""

from __future__ import annotations

from erp_odata_mcp.action_card_router import (
    ActionCardCandidate,
    ActionCardDecision,
    route_erp_action_card,
)
from erp_odata_mcp.counterfactual_filter_verifier import (
    CounterfactualVerificationReport,
    verify_counterfactual_odata_filter,
)
from erp_odata_mcp.idp_scope_guard import (
    BoundScopeDecision,
    IdPScopeFilterGuard,
    SapDisambiguationPlan,
    VerifiedIdPClaims,
    disambiguate_sap_module_identifiers,
)

__version__ = "1.2.0"

__all__ = [
    "ActionCardCandidate",
    "ActionCardDecision",
    "BoundScopeDecision",
    "CounterfactualVerificationReport",
    "IdPScopeFilterGuard",
    "SapDisambiguationPlan",
    "VerifiedIdPClaims",
    "__version__",
    "disambiguate_sap_module_identifiers",
    "route_erp_action_card",
    "verify_counterfactual_odata_filter",
]
