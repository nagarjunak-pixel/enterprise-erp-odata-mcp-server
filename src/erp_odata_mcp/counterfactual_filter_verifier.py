"""Counterfactual SAP OData v4 $filter perturbation verifier (arXiv:2611.34363).

Detects tautological, vacuous, and coincidence-passing OData v4 predicates by synthesizing
shadow entity snapshots across numeric boundaries, company codes, fiscal years, and status flips.
"""

from __future__ import annotations

import copy
from typing import Any

from pydantic import BaseModel, Field

from erp_odata_mcp.guardrails.filter_ast import (
    FilterNode,
    FilterParseError,
    FilterTypeMismatchError,
    UnfilterableFieldError,
    UnknownFilterFieldError,
    evaluate_filter_ast,
    parse_odata_filter,
)
from erp_odata_mcp.schema import create_sandbox_rows, get_entity_schema
from erp_odata_mcp.types import EntitySetSchema


class CounterfactualVerificationReport(BaseModel):
    """Result of perturbing SAP OData entity snapshots to test $filter faithfulness."""

    entity_set: str
    candidate_filter: str
    reference_filter: str | None = None
    verified: bool
    static_snapshot_match: bool
    counterfactual_match: bool
    coincidence_hack_caught: bool
    is_tautology: bool
    is_contradiction: bool
    snapshots_tested: int
    rows_evaluated: int
    divergence_reasons: list[str] = Field(default_factory=list)


def _collect_ast_literals(node: FilterNode, out: dict[str, list[Any]]) -> None:
    tag = node[0]
    if tag in {"and", "or"}:
        _collect_ast_literals(node[1], out)
        _collect_ast_literals(node[2], out)
    elif tag == "not":
        _collect_ast_literals(node[1], out)
    elif tag == "func":
        _, _, fld, val = node
        out.setdefault(str(fld), []).append(val)
    elif tag == "cmp":
        _, _, fld, val = node
        out.setdefault(str(fld), []).append(val)


def _default_value_for_type(edm_type: str, variant: int) -> Any:
    if edm_type == "Edm.Boolean":
        return bool(variant % 2 == 0)
    if edm_type == "Edm.Int32":
        return [0, 10, 2025, 2026, 9999][variant % 5]
    if edm_type == "Edm.Decimal":
        return [0.0, 999.99, 25000.0, 150000.0, 950000.0][variant % 5]
    if edm_type == "Edm.Date":
        return ["2025-12-31", "2026-01-01", "2026-06-30", "2026-11-29", "2027-01-01"][variant % 5]
    return ["ALPHA", "BETA", "MATCHED", "VARIANCE_HOLD", "PENDING_APPROVAL"][variant % 5]


def generate_counterfactual_snapshots(
    schema: EntitySetSchema,
    base_rows: list[dict[str, Any]],
    literals_by_field: dict[str, list[Any]],
) -> list[list[dict[str, Any]]]:
    """Synthesize 4 deterministic counterfactual shadow tables around schema & AST boundaries."""
    template: dict[str, Any] = (
        copy.deepcopy(base_rows[0])
        if base_rows
        else {p.name: _default_value_for_type(p.edm_type, 0) for p in schema.properties}
    )

    # Snapshot 1: Numeric & boundary epsilon perturbations around referenced literals
    snap_numeric: list[dict[str, Any]] = []
    for prop in schema.properties:
        if not prop.filterable:
            continue
        if prop.edm_type in {"Edm.Decimal", "Edm.Int32"}:
            anchors = [
                x for x in literals_by_field.get(prop.name, []) if isinstance(x, (int, float))
            ]
            if not anchors:
                anchors = [0, 25000] if prop.edm_type == "Edm.Decimal" else [0, 2026]
            for anchor in anchors:
                deltas = [-1, 0, 1] if prop.edm_type == "Edm.Int32" else [-0.01, 0.0, 0.01, 5000.0]
                for d in deltas:
                    r = copy.deepcopy(template)
                    val = anchor + d
                    r[prop.name] = int(val) if prop.edm_type == "Edm.Int32" else float(val)
                    snap_numeric.append(r)

    # Snapshot 2: Cross-company, currency, and key-id rotation (catches hardcoded key hacks)
    snap_org: list[dict[str, Any]] = []
    for idx, bukrs in enumerate(("1000", "2000", "3000", "4900")):
        for base in base_rows or [template]:
            r = copy.deepcopy(base)
            if any(p.name == "CompanyCode" for p in schema.properties):
                r["CompanyCode"] = bukrs
            for p in schema.properties:
                if p.is_key and p.edm_type == "Edm.String":
                    r[p.name] = f"CF-{idx}-{r.get(p.name, 'KEY')}"
            if any(p.name == "Currency" for p in schema.properties):
                r["Currency"] = ("EUR", "USD", "GBP", "CHF")[idx % 4]
            snap_org.append(r)

    # Snapshot 3: Status, boolean, and string-literal negation sweep (catches tautologies)
    snap_status: list[dict[str, Any]] = []
    for variant in range(6):
        r = copy.deepcopy(template)
        for p in schema.properties:
            if not p.filterable:
                continue
            r[p.name] = _default_value_for_type(p.edm_type, variant)
        snap_status.append(r)
    for fld, vals in literals_by_field.items():
        prop_obj = next((p for p in schema.properties if p.name == fld), None)
        if prop_obj is None or not prop_obj.filterable:
            continue
        for lit in vals:
            r_match = copy.deepcopy(template)
            r_match[fld] = lit
            snap_status.append(r_match)
            r_other = copy.deepcopy(template)
            if prop_obj.edm_type == "Edm.String":
                r_other[fld] = f"{lit}_COUNTERFACTUAL_DIFF"
            elif prop_obj.edm_type == "Edm.Boolean":
                r_other[fld] = not bool(lit)
            elif prop_obj.edm_type == "Edm.Int32":
                r_other[fld] = int(lit) + 17
            elif prop_obj.edm_type == "Edm.Decimal":
                r_other[fld] = float(lit) + 1234.5
            snap_status.append(r_other)

    # Snapshot 4: Combined Cartesian edge cases across referenced fields
    snap_combo: list[dict[str, Any]] = copy.deepcopy(base_rows)
    if len(literals_by_field) >= 2:
        fields = list(literals_by_field.keys())[:3]
        for mask in range(1 << len(fields)):
            r = copy.deepcopy(template)
            for bit, fld in enumerate(fields):
                prop_obj = next((p for p in schema.properties if p.name == fld), None)
                if prop_obj is None:
                    continue
                lit = literals_by_field[fld][0]
                if mask & (1 << bit):
                    r[fld] = lit
                else:
                    r[fld] = _default_value_for_type(prop_obj.edm_type, bit + 2)
            snap_combo.append(r)

    return [snap for snap in (snap_numeric, snap_org, snap_status, snap_combo) if snap]


def verify_counterfactual_odata_filter(
    entity_set: str,
    candidate_filter: str,
    *,
    reference_filter: str | None = None,
) -> CounterfactualVerificationReport:
    """Verify an OData v4 $filter against tautology/vacuity traps and optional reference oracle."""
    schema = get_entity_schema(entity_set)
    if schema is None:
        raise ValueError(f"Unknown Clean-Core EntitySet: {entity_set!r}")

    try:
        cand_ast = parse_odata_filter(candidate_filter, schema)
    except (
        FilterParseError,
        UnknownFilterFieldError,
        UnfilterableFieldError,
        FilterTypeMismatchError,
    ) as exc:
        return CounterfactualVerificationReport(
            entity_set=entity_set,
            candidate_filter=candidate_filter,
            reference_filter=reference_filter,
            verified=False,
            static_snapshot_match=False,
            counterfactual_match=False,
            coincidence_hack_caught=False,
            is_tautology=False,
            is_contradiction=False,
            snapshots_tested=0,
            rows_evaluated=0,
            divergence_reasons=[f"AST validation failed: {exc}"],
        )

    ref_ast: FilterNode | None = None
    if reference_filter is not None:
        ref_ast = parse_odata_filter(reference_filter, schema)

    literals: dict[str, list[Any]] = {}
    _collect_ast_literals(cand_ast, literals)
    if ref_ast is not None:
        _collect_ast_literals(ref_ast, literals)

    sandbox = create_sandbox_rows()
    static_rows = sandbox.get(entity_set, [])
    cf_snapshots = generate_counterfactual_snapshots(schema, static_rows, literals)
    all_snapshots = [static_rows, *cf_snapshots]

    total_rows = 0
    total_true = 0
    reasons: list[str] = []

    static_match = True
    if ref_ast is not None:
        for idx, row in enumerate(static_rows):
            if evaluate_filter_ast(cand_ast, row) != evaluate_filter_ast(ref_ast, row):
                static_match = False
                reasons.append(f"Static snapshot row {idx} diverged from reference invariant")
                break

    cf_match = True
    for s_idx, snap in enumerate(all_snapshots):
        for r_idx, row in enumerate(snap):
            total_rows += 1
            c_res = evaluate_filter_ast(cand_ast, row)
            if c_res:
                total_true += 1
            if ref_ast is not None and s_idx >= 1:
                r_res = evaluate_filter_ast(ref_ast, row)
                if c_res != r_res and cf_match:
                    cf_match = False
                    reasons.append(
                        f"Counterfactual snapshot {s_idx} row {r_idx} diverged "
                        f"(candidate={c_res}, reference={r_res})"
                    )

    is_tautology = total_rows > 0 and total_true == total_rows
    is_contradiction = total_rows > 0 and total_true == 0
    if is_tautology:
        reasons.append("Tautological $filter matched 100% of perturbed counterfactual states")
    if is_contradiction:
        reasons.append("Contradictory $filter matched 0% of perturbed counterfactual states")

    coincidence_hack = bool(ref_ast is not None and static_match and not cf_match)
    verified = (
        (not is_tautology)
        and (not is_contradiction)
        and (static_match if ref_ast is not None else True)
        and (cf_match if ref_ast is not None else True)
    )

    return CounterfactualVerificationReport(
        entity_set=entity_set,
        candidate_filter=candidate_filter,
        reference_filter=reference_filter,
        verified=verified,
        static_snapshot_match=static_match,
        counterfactual_match=cf_match,
        coincidence_hack_caught=coincidence_hack,
        is_tautology=is_tautology,
        is_contradiction=is_contradiction,
        snapshots_tested=len(all_snapshots),
        rows_evaluated=total_rows,
        divergence_reasons=reasons,
    )
