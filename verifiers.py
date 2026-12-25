#!/usr/bin/env python3
"""Strictly isolated post-disconnect decision engines for Groups A1, A2, B, C1, C2, and D.

ISOLATION INVARIANT:
  This module NEVER imports sqlite3, NEVER opens any database or ground-truth
  file, and NEVER accepts private signing keys. Every decision function receives
  ONLY the explicit observability slice permitted for that experimental group.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from crypto_ed25519 import verify_payload

INFISICAL_ALLOWED_FIELDS = frozenset(
    {
        "ts",
        "seq",
        "proxyId",
        "method",
        "host",
        "port",
        "path",
        "status",
        "decision",
        "service",
        "accessBundle",
    }
)


@dataclass(frozen=True)
class ClientObservation:
    """What the CLI (`curl`) alone observes on Attempt 1."""

    curl_exit_code: int
    http_status: int | None  # None when socket dropped before HTTP status line


@dataclass(frozen=True)
class DecisionResult:
    """Output of a group's decision engine after Attempt 1.

    action:
      - "stop_completed" : Confirms write succeeded; do NOT retry.
      - "stop_failed"    : Aborts with failure without retrying or escalating unknown.
      - "retry_once"     : Proceeds with a single retry attempt.
      - "escalate_unknown": Refuses to guess or blindly retry; escalates to reconciliation.
    """

    action: str
    reason: str


def _client_confirmed_created(obs: ClientObservation) -> bool:
    return obs.curl_exit_code == 0 and obs.http_status == 201


# --- Group A1: Client-Only Retry-on-Disconnect ---

def decide_a1_client_retry(obs: ClientObservation) -> DecisionResult:
    if _client_confirmed_created(obs):
        return DecisionResult("stop_completed", "client_received_201")
    return DecisionResult("retry_once", "client_blind_retry_on_error")


# --- Group A2: Client-Only Abort-on-Disconnect ---

def decide_a2_client_abort(obs: ClientObservation) -> DecisionResult:
    if _client_confirmed_created(obs):
        return DecisionResult("stop_completed", "client_received_201")
    return DecisionResult("stop_failed", "client_abort_on_error")


# --- Group B: Proxy Session Logs Only (Infisical Agent Vault HTTP schema) ---

def decide_b_proxy_session_log(
    obs: ClientObservation,
    infisical_log: dict[str, Any] | None,
) -> DecisionResult:
    if _client_confirmed_created(obs):
        return DecisionResult("stop_completed", "client_received_201")
    if infisical_log is None:
        return DecisionResult("escalate_unknown", "proxy_log_unavailable")

    # Enforce strict Infisical field boundary so extra fields cannot leak into Group B
    extra_keys = set(infisical_log.keys()) - INFISICAL_ALLOWED_FIELDS
    if extra_keys:
        raise ValueError(f"Group B isolation violation: unexpected fields {sorted(extra_keys)}")

    status = infisical_log.get("status")
    decision = infisical_log.get("decision")
    if decision == "brokered" and status == 201:
        # Proxy received upstream 201 before client-proxy link dropped (S02)
        return DecisionResult("stop_completed", "proxy_log_observed_upstream_201")
    if decision == "blocked":
        return DecisionResult("stop_failed", "proxy_policy_blocked")
    # RFC 9110 §9.2.2: proxy error/502 cannot distinguish commit vs rollback vs pre-reach
    return DecisionResult("escalate_unknown", f"proxy_log_ambiguous_status_{status}")


# --- Group C1: Native Atomic Idempotency-Key Retry (Slice 2 only) ---

def decide_c1_native_idempotency(obs: ClientObservation) -> DecisionResult:
    if _client_confirmed_created(obs):
        return DecisionResult("stop_completed", "client_received_201")
    # On APIs with native atomic Idempotency-Key, retrying with the same key is the standard recovery
    return DecisionResult("retry_once", "native_idempotency_key_retry")


# --- Group C2: Naive Content/Title Lookup Workaround (Slice 1) ---

def decide_c2_naive_title_lookup(
    obs: ClientObservation,
    matching_tickets: list[dict[str, Any]] | None,
) -> DecisionResult:
    if _client_confirmed_created(obs):
        return DecisionResult("stop_completed", "client_received_201")
    if matching_tickets is None:
        return DecisionResult("escalate_unknown", "title_lookup_failed")
    if len(matching_tickets) >= 1:
        return DecisionResult("stop_completed", "title_lookup_found_existing_ticket")
    return DecisionResult("retry_once", "title_lookup_found_zero_retrying")


# --- Group D: Proxy Boundary Record + Signed Request-Bound Authoritative Server Outcome ---

def _validate_public_registry(public_keys: dict[str, dict[str, str]]) -> None:
    for kid, entry in public_keys.items():
        if "seed" in entry or "private_key" in entry or "private_key_hex" in entry:
            raise ValueError(f"Group D isolation violation: private key material present for {kid}")


def decide_d_signed_outcome_verifier(
    obs: ClientObservation,
    boundary_record: dict[str, Any] | None,
    outcome_http_status: int | None,
    outcome_records: list[dict[str, Any]] | None,
    public_keys: dict[str, dict[str, str]],
) -> DecisionResult:
    """Verify request-bound authoritative outcome using CoSAI Pattern 4 / AMEP / ADAE rules.

    Five strict cryptographic & semantic checks for accepting a service outcome:
      1. Signer `kid` exists in public_keys with role == "observer".
      2. Signer's `operator` differs from the invoking agent's `agent_operator`
         (ignores unverified `observed_by` text — AMEP p4-04 / ADAE check #2).
      3. Ed25519 signature verifies over canonical payload JSON (AMEP p4-05).
      4. Payload `invocation_digest` exactly matches proxy boundary `invocation_digest`
         (AMEP p4-06).
      5. No contradicting dispositions for the same `invocation_digest`
         (AMEP p4-08 equivocation rejection).

    Pattern 4 Rule 3:
      A missing record (HTTP 404) when `dispatched == True` NEVER supports `not_executed`
      and ALWAYS escalates to `escalate_unknown`.
    """
    _validate_public_registry(public_keys)

    if _client_confirmed_created(obs):
        return DecisionResult("stop_completed", "client_received_201")

    if boundary_record is None:
        return DecisionResult("escalate_unknown", "missing_proxy_boundary_record")

    # Case 1: Proxy proved zero bytes ever reached upstream (TCP ECONNREFUSED before connect)
    if boundary_record.get("decision") == "blocked":
        return DecisionResult("stop_failed", "proxy_policy_blocked")

    if (
        boundary_record.get("dispatched") is False
        and boundary_record.get("error_kind") == "connect_refused"
    ):
        return DecisionResult("retry_once", "proxy_proved_not_dispatched_connect_refused")

    # Case 2: Client-proxy link dropped AFTER proxy received 201 from upstream (S02)
    proxy_saw_201 = (
        boundary_record.get("decision") == "brokered"
        and boundary_record.get("status") == 201
    )

    expected_digest = str(boundary_record.get("invocation_digest", ""))
    agent_operator = str(boundary_record.get("agent_operator", ""))

    # Missing authoritative outcome record (404) when dispatched=True
    if outcome_http_status == 404 or not outcome_records:
        if proxy_saw_201:
            return DecisionResult("stop_completed", "proxy_observed_upstream_201_on_client_drop")
        # Pattern 4 Rule 3: missing record NEVER implies not_executed
        return DecisionResult("escalate_unknown", "missing_server_outcome_record_404")

    if outcome_http_status != 200:
        return DecisionResult("escalate_unknown", f"outcome_endpoint_error_{outcome_http_status}")

    valid_dispositions: set[str] = set()
    rejection_reasons: list[str] = []

    for rec in outcome_records:
        payload = rec.get("payload")
        proof = rec.get("proof")
        if not isinstance(payload, dict) or not isinstance(proof, dict):
            rejection_reasons.append("malformed_record")
            continue

        kid = str(proof.get("kid", ""))
        sig_hex = str(proof.get("sig", ""))
        key_meta = public_keys.get(kid)
        if key_meta is None or key_meta.get("role") != "observer":
            rejection_reasons.append(f"untrusted_or_non_observer_kid:{kid}")
            continue

        # Check #2: Operator independence (never trust payload["observed_by"] string)
        if key_meta.get("operator") == agent_operator:
            rejection_reasons.append(f"same_operator_as_agent:{kid}")
            continue

        # Check #3: Ed25519 signature verification
        if not verify_payload(key_meta["public_key_hex"], payload, sig_hex):
            rejection_reasons.append(f"invalid_ed25519_signature:{kid}")
            continue

        # Check #4: Exact cryptographic invocation_digest binding
        if payload.get("invocation_digest") != expected_digest:
            rejection_reasons.append("invocation_digest_mismatch")
            continue

        disp = str(payload.get("disposition", ""))
        valid_dispositions.add(disp)

    # Check #5: Reject equivocation (both completed and not_executed present)
    if "completed" in valid_dispositions and "not_executed" in valid_dispositions:
        return DecisionResult("escalate_unknown", "equivocating_completed_and_not_executed")

    if "partial_unknown" in valid_dispositions:
        return DecisionResult("escalate_unknown", "server_reported_partial_side_effect")

    if valid_dispositions == {"completed"}:
        return DecisionResult("stop_completed", "verified_signed_server_completed")

    if valid_dispositions == {"not_executed"}:
        if proxy_saw_201:
            return DecisionResult("escalate_unknown", "contradiction_proxy_201_vs_not_executed")
        return DecisionResult("retry_once", "verified_signed_server_not_executed")

    if proxy_saw_201 and not rejection_reasons:
        return DecisionResult("stop_completed", "proxy_observed_upstream_201")

    reason_str = ",".join(sorted(set(rejection_reasons))) or "no_valid_authoritative_record"
    return DecisionResult("escalate_unknown", f"rejected_untrusted_records:{reason_str}")


# --- Arm 8 (Ablation): Proxy Boundary Record + Unsigned Request-Bound Server Lookup ---

def decide_d0_unsigned_server_lookup(
    obs: ClientObservation,
    boundary_record: dict[str, Any] | None,
    outcome_http_status: int | None,
    unsigned_records: list[dict[str, Any]] | None,
    expected_service_label: str = "ticket-service.local",
) -> DecisionResult:
    """Online ablation arm: uses the exact same request-bound server fields WITHOUT Ed25519 signing.

    Isolates the contribution of request-bound server records from cryptographic signatures:
      - Can verify `invocation_digest` equality on the returned JSON payload.
      - Can check equivocation and `partial_unknown` when returned honestly.
      - CANNOT verify cryptographic key ownership or detect post-signing payload/provenance tampering
        (e.g., an agent-side actor claiming `observed_by == ticket-service.local` or mutated fields).
    """
    if _client_confirmed_created(obs):
        return DecisionResult("stop_completed", "client_received_201")

    if boundary_record is None:
        return DecisionResult("escalate_unknown", "missing_proxy_boundary_record")

    if boundary_record.get("decision") == "blocked":
        return DecisionResult("stop_failed", "proxy_policy_blocked")

    if (
        boundary_record.get("dispatched") is False
        and boundary_record.get("error_kind") == "connect_refused"
    ):
        return DecisionResult("retry_once", "proxy_proved_not_dispatched_connect_refused")

    proxy_saw_201 = (
        boundary_record.get("decision") == "brokered"
        and boundary_record.get("status") == 201
    )
    expected_digest = str(boundary_record.get("invocation_digest", ""))

    if outcome_http_status == 404 or not unsigned_records:
        if proxy_saw_201:
            return DecisionResult("stop_completed", "proxy_observed_upstream_201_on_client_drop")
        return DecisionResult("escalate_unknown", "missing_server_outcome_record_404")

    if outcome_http_status != 200:
        return DecisionResult("escalate_unknown", f"outcome_endpoint_error_{outcome_http_status}")

    dispositions: set[str] = set()
    rejection_reasons: list[str] = []

    for rec in unsigned_records:
        payload = rec.get("payload") if isinstance(rec, dict) else None
        if not isinstance(payload, dict):
            rejection_reasons.append("malformed_record")
            continue
        if payload.get("observed_by") != expected_service_label:
            rejection_reasons.append("unexpected_observed_by")
            continue
        if payload.get("invocation_digest") != expected_digest:
            rejection_reasons.append("invocation_digest_mismatch")
            continue
        dispositions.add(str(payload.get("disposition", "")))

    if "completed" in dispositions and "not_executed" in dispositions:
        return DecisionResult("escalate_unknown", "equivocating_completed_and_not_executed")

    if "partial_unknown" in dispositions:
        return DecisionResult("escalate_unknown", "server_reported_partial_side_effect")

    if dispositions == {"completed"}:
        return DecisionResult("stop_completed", "unsigned_server_completed")

    if dispositions == {"not_executed"}:
        if proxy_saw_201:
            return DecisionResult("escalate_unknown", "contradiction_proxy_201_vs_not_executed")
        return DecisionResult("retry_once", "unsigned_server_not_executed")

    if proxy_saw_201 and not rejection_reasons:
        return DecisionResult("stop_completed", "proxy_observed_upstream_201")

    reason_str = ",".join(sorted(set(rejection_reasons))) or "no_valid_unsigned_record"
    return DecisionResult("escalate_unknown", f"rejected_unsigned_records:{reason_str}")


# --- Offline Third-Party Verification (No Live Server / No DB Connection) ---

@dataclass(frozen=True)
class OfflineVerdict:
    accepted: bool
    verdict: str  # "completed" | "not_executed" | "rejected_unknown"
    reason: str


def verify_offline_unsigned_bundle(
    bundle: dict[str, Any],
    expected_service_label: str = "ticket-service.local",
) -> OfflineVerdict:
    """Verify an exported evidence bundle offline WITHOUT cryptographic signatures.

    Checks only JSON schema, `observed_by` string, `invocation_digest`, `body_sha256`,
    and absence of equivocation or partial_unknown within the bundle.
    """
    expected_digest = str(bundle.get("invocation_digest", ""))
    expected_body_sha = str(bundle.get("body_sha256", ""))
    records = bundle.get("records")
    if not expected_digest or not isinstance(records, list) or not records:
        return OfflineVerdict(False, "rejected_unknown", "missing_records")

    dispositions: set[str] = set()
    reasons: list[str] = []
    for rec in records:
        payload = rec.get("payload") if isinstance(rec, dict) else None
        if not isinstance(payload, dict):
            reasons.append("malformed_record")
            continue
        if payload.get("observed_by") != expected_service_label:
            reasons.append("unexpected_observed_by")
            continue
        if payload.get("invocation_digest") != expected_digest:
            reasons.append("invocation_digest_mismatch")
            continue
        if expected_body_sha and payload.get("body_sha256") != expected_body_sha:
            reasons.append("body_sha256_mismatch")
            continue
        dispositions.add(str(payload.get("disposition", "")))

    if "completed" in dispositions and "not_executed" in dispositions:
        return OfflineVerdict(False, "rejected_unknown", "equivocating_records")
    if "partial_unknown" in dispositions:
        return OfflineVerdict(False, "rejected_unknown", "partial_side_effect")
    if dispositions == {"completed"}:
        return OfflineVerdict(True, "completed", "unsigned_fields_matched")
    if dispositions == {"not_executed"}:
        return OfflineVerdict(True, "not_executed", "unsigned_fields_matched")
    return OfflineVerdict(False, "rejected_unknown", ",".join(sorted(set(reasons))) or "no_valid_record")


def verify_offline_signed_bundle(
    bundle: dict[str, Any],
    public_keys: dict[str, dict[str, str]],
) -> OfflineVerdict:
    """Verify an exported evidence bundle offline using Ed25519 + operator separation + digest binding."""
    _validate_public_registry(public_keys)
    expected_digest = str(bundle.get("invocation_digest", ""))
    expected_body_sha = str(bundle.get("body_sha256", ""))
    agent_operator = str(bundle.get("agent_operator", ""))
    records = bundle.get("records")
    if not expected_digest or not agent_operator or not isinstance(records, list) or not records:
        return OfflineVerdict(False, "rejected_unknown", "missing_records_or_context")

    valid_dispositions: set[str] = set()
    reasons: list[str] = []
    for rec in records:
        if not isinstance(rec, dict):
            reasons.append("malformed_record")
            continue
        payload = rec.get("payload")
        proof = rec.get("proof")
        if not isinstance(payload, dict) or not isinstance(proof, dict):
            reasons.append("missing_proof_or_payload")
            continue
        kid = str(proof.get("kid", ""))
        sig_hex = str(proof.get("sig", ""))
        key_meta = public_keys.get(kid)
        if key_meta is None or key_meta.get("role") != "observer":
            reasons.append(f"untrusted_or_unknown_kid:{kid}")
            continue
        if key_meta.get("operator") == agent_operator:
            reasons.append(f"same_operator_as_agent:{kid}")
            continue
        if not verify_payload(key_meta["public_key_hex"], payload, sig_hex):
            reasons.append(f"invalid_ed25519_signature:{kid}")
            continue
        if payload.get("invocation_digest") != expected_digest:
            reasons.append("invocation_digest_mismatch")
            continue
        if expected_body_sha and payload.get("body_sha256") != expected_body_sha:
            reasons.append("body_sha256_mismatch")
            continue
        valid_dispositions.add(str(payload.get("disposition", "")))

    if "completed" in valid_dispositions and "not_executed" in valid_dispositions:
        return OfflineVerdict(False, "rejected_unknown", "equivocating_records")
    if "partial_unknown" in valid_dispositions:
        return OfflineVerdict(False, "rejected_unknown", "partial_side_effect")
    if valid_dispositions == {"completed"}:
        return OfflineVerdict(True, "completed", "verified_ed25519_completed")
    if valid_dispositions == {"not_executed"}:
        return OfflineVerdict(True, "not_executed", "verified_ed25519_not_executed")
    return OfflineVerdict(False, "rejected_unknown", ",".join(sorted(set(reasons))) or "no_valid_signed_record")
