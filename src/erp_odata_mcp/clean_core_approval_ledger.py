"""Fail-closed, hash-chained human approval gate for mutating clean-core ERP OData operations."""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any, Literal

from pydantic import BaseModel

HttpMethod = Literal["GET", "HEAD", "POST", "PATCH", "PUT", "DELETE"]
ApproverRole = Literal["analyst", "finance_manager", "finance_controller", "cfo"]
ApprovalStatus = Literal["ALLOW_READ", "ALLOW_APPROVED_WRITE", "BLOCKED"]

ApprovalErrorCode = Literal[
    "MISSING_APPROVAL_TOKEN",
    "INVALID_TOKEN_SIGNATURE",
    "ROLE_INSUFFICIENT",
    "TENANT_MISMATCH",
    "OPERATION_MISMATCH",
    "PAYLOAD_DIGEST_MISMATCH",
    "TOKEN_EXPIRED",
    "TOKEN_NOT_YET_VALID",
    "TOKEN_REPLAYED",
]

ROLE_RANK: dict[ApproverRole, int] = {
    "analyst": 1,
    "finance_manager": 2,
    "finance_controller": 3,
    "cfo": 4,
}

DEFAULT_MIN_ROLE_BY_METHOD: dict[str, ApproverRole] = {
    "POST": "finance_manager",
    "PATCH": "finance_manager",
    "PUT": "finance_controller",
    "DELETE": "finance_controller",
}

_GENESIS_HASH = "0" * 64


def canonical_payload_digest(payload: dict[str, Any] | None) -> str:
    """Compute a deterministic SHA-256 hex digest for a JSON-serializable write payload."""
    normalized = json.dumps(payload or {}, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def _canonical_token_bytes(token: ApprovalToken) -> bytes:
    """Serialize all security-relevant token fields canonically for HMAC signing."""
    body = {
        "token_id": token.token_id,
        "approver_id": token.approver_id,
        "approver_role": token.approver_role,
        "tenant_id": token.tenant_id,
        "entity_set": token.entity_set,
        "http_method": token.http_method,
        "payload_digest": token.payload_digest,
        "issued_at_epoch": token.issued_at_epoch,
        "expires_at_epoch": token.expires_at_epoch,
    }
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "utf-8"
    )


class ApprovalToken(BaseModel):
    """Signed single-use human approval binding role, tenant, entity, method, and payload."""

    token_id: str
    approver_id: str
    approver_role: ApproverRole
    tenant_id: str
    entity_set: str
    http_method: HttpMethod
    payload_digest: str
    issued_at_epoch: int
    expires_at_epoch: int
    signature_hex: str = ""


class WriteOperationRequest(BaseModel):
    """Incoming OData operation evaluated before hitting the ERP core."""

    request_id: str
    tenant_id: str
    entity_set: str
    http_method: HttpMethod
    payload: dict[str, Any] | None = None
    now_epoch: int
    approval_token: ApprovalToken | None = None


class ApprovalAuditRecord(BaseModel):
    """Immutable hash-chained audit entry recording every allow or block decision."""

    seq: int
    request_id: str
    tenant_id: str
    entity_set: str
    http_method: HttpMethod
    status: ApprovalStatus
    error_code: ApprovalErrorCode | None = None
    approver_id: str | None = None
    token_id: str | None = None
    payload_digest: str
    timestamp_epoch: int
    prev_hash: str
    entry_hash: str


class ApprovalDecision(BaseModel):
    """Structured gate result suitable for JSON-RPC 2.0 MCP error/result envelopes."""

    status: ApprovalStatus
    allowed: bool
    error_code: ApprovalErrorCode | None = None
    jsonrpc_code: int | None = None
    detail: str
    audit_seq: int
    entry_hash: str


def sign_approval_token(
    *,
    secret: bytes,
    token_id: str,
    approver_id: str,
    approver_role: ApproverRole,
    tenant_id: str,
    entity_set: str,
    http_method: HttpMethod,
    payload: dict[str, Any] | None,
    issued_at_epoch: int,
    expires_at_epoch: int,
) -> ApprovalToken:
    """Create and HMAC-SHA256-sign a single-use approval token bound to one write payload."""
    unsigned = ApprovalToken(
        token_id=token_id,
        approver_id=approver_id,
        approver_role=approver_role,
        tenant_id=tenant_id,
        entity_set=entity_set,
        http_method=http_method,
        payload_digest=canonical_payload_digest(payload),
        issued_at_epoch=issued_at_epoch,
        expires_at_epoch=expires_at_epoch,
    )
    sig = hmac.new(secret, _canonical_token_bytes(unsigned), hashlib.sha256).hexdigest()
    return unsigned.model_copy(update={"signature_hex": sig})


def _compute_entry_hash(record_fields: dict[str, Any]) -> str:
    raw = json.dumps(record_fields, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


class CleanCoreApprovalLedger:
    """Enforces signed single-use human approvals for mutating OData operations with audit chain."""

    def __init__(
        self,
        signing_secret: bytes,
        min_role_by_method: dict[str, ApproverRole] | None = None,
    ) -> None:
        if len(signing_secret) < 16:
            raise ValueError("signing_secret must be at least 16 bytes")
        self._secret = signing_secret
        self._min_role: dict[str, ApproverRole] = (
            dict(DEFAULT_MIN_ROLE_BY_METHOD)
            if min_role_by_method is None
            else dict(min_role_by_method)
        )
        self._used_token_ids: set[str] = set()
        self._ledger: list[ApprovalAuditRecord] = []

    @property
    def ledger(self) -> list[ApprovalAuditRecord]:
        """Return a shallow copy of the immutable audit entries."""
        return list(self._ledger)

    def _append_record(
        self,
        req: WriteOperationRequest,
        digest: str,
        status: ApprovalStatus,
        error_code: ApprovalErrorCode | None,
        jsonrpc_code: int | None,
        detail: str,
    ) -> ApprovalDecision:
        seq = len(self._ledger) + 1
        prev_hash = self._ledger[-1].entry_hash if self._ledger else _GENESIS_HASH
        approver_id = req.approval_token.approver_id if req.approval_token else None
        token_id = req.approval_token.token_id if req.approval_token else None
        fields: dict[str, Any] = {
            "seq": seq,
            "request_id": req.request_id,
            "tenant_id": req.tenant_id,
            "entity_set": req.entity_set,
            "http_method": req.http_method,
            "status": status,
            "error_code": error_code,
            "approver_id": approver_id,
            "token_id": token_id,
            "payload_digest": digest,
            "timestamp_epoch": req.now_epoch,
            "prev_hash": prev_hash,
        }
        entry_hash = _compute_entry_hash(fields)
        self._ledger.append(ApprovalAuditRecord(**fields, entry_hash=entry_hash))
        return ApprovalDecision(
            status=status,
            allowed=status != "BLOCKED",
            error_code=error_code,
            jsonrpc_code=jsonrpc_code,
            detail=detail,
            audit_seq=seq,
            entry_hash=entry_hash,
        )

    def evaluate(self, req: WriteOperationRequest) -> ApprovalDecision:
        """Evaluate an OData request; read operations pass, writes fail closed without valid approval."""
        digest = canonical_payload_digest(req.payload)
        if req.http_method in ("GET", "HEAD"):
            return self._append_record(
                req,
                digest,
                "ALLOW_READ",
                None,
                None,
                "Read-only OData query allowed without approval token.",
            )

        tok = req.approval_token
        if tok is None:
            return self._append_record(
                req,
                digest,
                "BLOCKED",
                "MISSING_APPROVAL_TOKEN",
                -32001,
                f"Mutating {req.http_method} on {req.entity_set} requires a signed human approval token.",
            )

        expected_sig = hmac.new(
            self._secret, _canonical_token_bytes(tok), hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(expected_sig, tok.signature_hex):
            return self._append_record(
                req,
                digest,
                "BLOCKED",
                "INVALID_TOKEN_SIGNATURE",
                -32002,
                "Approval token HMAC-SHA256 signature verification failed.",
            )

        if tok.token_id in self._used_token_ids:
            return self._append_record(
                req,
                digest,
                "BLOCKED",
                "TOKEN_REPLAYED",
                -32003,
                f"Approval token {tok.token_id} was already consumed.",
            )

        if req.now_epoch < tok.issued_at_epoch:
            return self._append_record(
                req,
                digest,
                "BLOCKED",
                "TOKEN_NOT_YET_VALID",
                -32004,
                "Approval token issued_at_epoch is in the future.",
            )

        if req.now_epoch > tok.expires_at_epoch:
            return self._append_record(
                req,
                digest,
                "BLOCKED",
                "TOKEN_EXPIRED",
                -32005,
                "Approval token has expired.",
            )

        if tok.tenant_id != req.tenant_id:
            return self._append_record(
                req,
                digest,
                "BLOCKED",
                "TENANT_MISMATCH",
                -32006,
                f"Token tenant {tok.tenant_id} does not match request tenant {req.tenant_id}.",
            )

        if tok.entity_set != req.entity_set or tok.http_method != req.http_method:
            return self._append_record(
                req,
                digest,
                "BLOCKED",
                "OPERATION_MISMATCH",
                -32007,
                "Approval token does not match target entity_set or http_method.",
            )

        if not hmac.compare_digest(tok.payload_digest, digest):
            return self._append_record(
                req,
                digest,
                "BLOCKED",
                "PAYLOAD_DIGEST_MISMATCH",
                -32008,
                "Request payload digest does not match signed approval digest.",
            )

        required_role = self._min_role.get(req.http_method, "finance_controller")
        if ROLE_RANK[tok.approver_role] < ROLE_RANK[required_role]:
            return self._append_record(
                req,
                digest,
                "BLOCKED",
                "ROLE_INSUFFICIENT",
                -32009,
                f"Role {tok.approver_role} is below required role {required_role} for {req.http_method}.",
            )

        self._used_token_ids.add(tok.token_id)
        return self._append_record(
            req,
            digest,
            "ALLOW_APPROVED_WRITE",
            None,
            None,
            f"Approved by {tok.approver_id} ({tok.approver_role}) for {req.http_method} {req.entity_set}.",
        )

    def verify_chain(self) -> tuple[bool, int | None]:
        """Recompute every audit entry hash and prev_hash link; returns (ok, first_bad_seq)."""
        prev = _GENESIS_HASH
        for idx, rec in enumerate(self._ledger, start=1):
            if rec.seq != idx or rec.prev_hash != prev:
                return False, rec.seq
            fields: dict[str, Any] = {
                "seq": rec.seq,
                "request_id": rec.request_id,
                "tenant_id": rec.tenant_id,
                "entity_set": rec.entity_set,
                "http_method": rec.http_method,
                "status": rec.status,
                "error_code": rec.error_code,
                "approver_id": rec.approver_id,
                "token_id": rec.token_id,
                "payload_digest": rec.payload_digest,
                "timestamp_epoch": rec.timestamp_epoch,
                "prev_hash": rec.prev_hash,
            }
            if not hmac.compare_digest(_compute_entry_hash(fields), rec.entry_hash):
                return False, rec.seq
            prev = rec.entry_hash
        return True, None
