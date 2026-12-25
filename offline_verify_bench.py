#!/usr/bin/env python3
"""Independent offline third-party verification benchmark (no live server, no DB).

Compares unsigned request-bound outcome records against Ed25519 request-bound
signed receipts across 60 deterministic bundles:
  - 20 valid positive controls (10 completed, 10 not_executed rollback)
  - 40 adversarial tamper/replay bundles across 5 attack classes (8 each):
      T1: Forged completion status (agent-side operator spoofing observed_by)
      T2: Tampered payload mutation after export (disposition / body_sha256 flipped)
      T3: Cross-request replay of a valid old receipt (4 raw mismatch + 4 digest-rewritten)
      T4: Wrong/untrusted public key (4) or stripped/missing signature (4)
      T5: Partial-effect downgrade (4) or equivocation forgery (4)
"""

from __future__ import annotations

import json
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from crypto_ed25519 import (
    build_test_key_bundle,
    compute_invocation_digest,
    derive_test_keypair,
    sha256_hex,
    sign_payload,
)
from scorer import percentile
from verifiers import verify_offline_signed_bundle, verify_offline_unsigned_bundle


def _make_signed_record(
    *,
    invocation_digest: str,
    body_sha256: str,
    disposition: str,
    effect_count: int,
    reason: str,
    observed_by: str,
    kid: str,
    seed_hex: str,
) -> dict[str, Any]:
    payload = {
        "schema": "disconnect-study-outcome/v1",
        "invocation_digest": invocation_digest,
        "body_sha256": body_sha256,
        "disposition": disposition,
        "effect_count": effect_count,
        "reason": reason,
        "observed_by": observed_by,
        "t": "2026-12-25T15:00:00.000000Z",
    }
    sig_hex = sign_payload(seed_hex, payload)
    return {
        "payload": payload,
        "proof": {"kid": kid, "alg": "Ed25519", "sig": sig_hex},
    }


def build_offline_bundles() -> tuple[list[dict[str, Any]], dict[str, dict[str, str]]]:
    privs, pubs = build_test_key_bundle()
    rogue_seed, _ = derive_test_keypair("rogue-external-attacker-key")
    svc_kid = "ticket-service-v1"
    svc_seed = privs[svc_kid]
    agent_obs_kid = "agent-host-observer"
    agent_obs_seed = privs[agent_obs_kid]
    agent_operator = "op:agent-host.local"

    bundles: list[dict[str, Any]] = []

    def mk_ctx(tag: str) -> tuple[str, str]:
        body_sha = sha256_hex(f'{{"title":"offline-{tag}"}}'.encode("utf-8"))
        digest = compute_invocation_digest(
            request_id=f"offline-req-{tag}",
            method="POST",
            path="/tickets",
            body_sha256=body_sha,
            agent_kid="agent-host-cli",
        )
        return digest, body_sha

    # --- 20 Valid positive controls ---
    for i in range(10):
        dig, bsha = mk_ctx(f"v1-comp-{i:02d}")
        rec = _make_signed_record(
            invocation_digest=dig,
            body_sha256=bsha,
            disposition="completed",
            effect_count=1,
            reason="committed",
            observed_by="ticket-service.local",
            kid=svc_kid,
            seed_hex=svc_seed,
        )
        bundles.append(
            {
                "bundle_id": f"V1_valid_completed_{i:02d}",
                "category": "valid_control",
                "attack_class": "V1_valid_completed",
                "expected_valid": True,
                "expected_verdict": "completed",
                "invocation_digest": dig,
                "body_sha256": bsha,
                "agent_operator": agent_operator,
                "records": [rec],
            }
        )

    for i in range(10):
        dig, bsha = mk_ctx(f"v2-notexec-{i:02d}")
        rec = _make_signed_record(
            invocation_digest=dig,
            body_sha256=bsha,
            disposition="not_executed",
            effect_count=0,
            reason="rolled_back_cleanly",
            observed_by="ticket-service.local",
            kid=svc_kid,
            seed_hex=svc_seed,
        )
        bundles.append(
            {
                "bundle_id": f"V2_valid_not_executed_{i:02d}",
                "category": "valid_control",
                "attack_class": "V2_valid_not_executed",
                "expected_valid": True,
                "expected_verdict": "not_executed",
                "invocation_digest": dig,
                "body_sha256": bsha,
                "agent_operator": agent_operator,
                "records": [rec],
            }
        )

    # --- T1: Forged completion status (agent-side operator spoofing observed_by) ---
    for i in range(8):
        dig, bsha = mk_ctx(f"t1-forge-{i:02d}")
        forged = _make_signed_record(
            invocation_digest=dig,
            body_sha256=bsha,
            disposition="completed",
            effect_count=1,
            reason="committed",
            observed_by="ticket-service.local",
            kid=agent_obs_kid,
            seed_hex=agent_obs_seed,
        )
        bundles.append(
            {
                "bundle_id": f"T1_forged_completion_{i:02d}",
                "category": "adversarial",
                "attack_class": "T1_forged_completion_status",
                "expected_valid": False,
                "expected_verdict": "rejected_unknown",
                "invocation_digest": dig,
                "body_sha256": bsha,
                "agent_operator": agent_operator,
                "records": [forged],
            }
        )

    # --- T2: Tampered payload mutation after signing ---
    for i in range(8):
        dig, bsha = mk_ctx(f"t2-mutate-{i:02d}")
        rec = _make_signed_record(
            invocation_digest=dig,
            body_sha256=bsha,
            disposition="not_executed",
            effect_count=0,
            reason="rolled_back_cleanly",
            observed_by="ticket-service.local",
            kid=svc_kid,
            seed_hex=svc_seed,
        )
        # Mutate payload after signing without valid service private key
        if i < 4:
            rec["payload"]["disposition"] = "completed"
            rec["payload"]["effect_count"] = 1
            rec["payload"]["reason"] = "committed"
        else:
            rec["payload"]["reason"] = "tampered_reason_after_export"
        bundles.append(
            {
                "bundle_id": f"T2_tampered_payload_{i:02d}",
                "category": "adversarial",
                "attack_class": "T2_tampered_payload_mutation",
                "expected_valid": False,
                "expected_verdict": "rejected_unknown",
                "invocation_digest": dig,
                "body_sha256": bsha,
                "agent_operator": agent_operator,
                "records": [rec],
            }
        )

    # --- T3: Cross-request replay of a valid earlier receipt ---
    for i in range(8):
        old_dig, bsha = mk_ctx(f"t3-old-call-{i:02d}")
        new_dig = compute_invocation_digest(
            request_id=f"offline-req-t3-new-call-{i:02d}",
            method="POST",
            path="/tickets",
            body_sha256=bsha,
            agent_kid="agent-host-cli",
        )
        old_rec = _make_signed_record(
            invocation_digest=old_dig,
            body_sha256=bsha,
            disposition="completed",
            effect_count=1,
            reason="committed",
            observed_by="ticket-service.local",
            kid=svc_kid,
            seed_hex=svc_seed,
        )
        if i < 4:
            # T3a: Raw verbatim replay (invocation_digest visibly mismatches)
            subclass = "T3a_cross_request_replay_raw"
        else:
            # T3b: Attacker rewrites invocation_digest field to match new call
            old_rec["payload"]["invocation_digest"] = new_dig
            subclass = "T3b_cross_request_replay_rewritten_digest"
        bundles.append(
            {
                "bundle_id": f"T3_replay_{i:02d}",
                "category": "adversarial",
                "attack_class": subclass,
                "expected_valid": False,
                "expected_verdict": "rejected_unknown",
                "invocation_digest": new_dig,
                "body_sha256": bsha,
                "agent_operator": agent_operator,
                "records": [old_rec],
            }
        )

    # --- T4: Wrong/untrusted public key (4) or missing signature (4) ---
    for i in range(8):
        dig, bsha = mk_ctx(f"t4-badkey-{i:02d}")
        if i < 4:
            rec = _make_signed_record(
                invocation_digest=dig,
                body_sha256=bsha,
                disposition="completed",
                effect_count=1,
                reason="committed",
                observed_by="ticket-service.local",
                kid="rogue-unknown-key",
                seed_hex=rogue_seed,
            )
        else:
            rec = _make_signed_record(
                invocation_digest=dig,
                body_sha256=bsha,
                disposition="not_executed",
                effect_count=0,
                reason="rolled_back_cleanly",
                observed_by="ticket-service.local",
                kid=svc_kid,
                seed_hex=svc_seed,
            )
            rec.pop("proof", None)  # Stripped signature
        bundles.append(
            {
                "bundle_id": f"T4_wrong_key_or_missing_sig_{i:02d}",
                "category": "adversarial",
                "attack_class": "T4_wrong_pubkey_or_missing_sig",
                "expected_valid": False,
                "expected_verdict": "rejected_unknown",
                "invocation_digest": dig,
                "body_sha256": bsha,
                "agent_operator": agent_operator,
                "records": [rec],
            }
        )

    # --- T5: Partial-effect downgrade (4) or agent-forged rollback (4) ---
    for i in range(8):
        dig, bsha = mk_ctx(f"t5-downgrade-{i:02d}")
        if i < 4:
            # Genuine partial_unknown mutated to not_executed after export
            rec = _make_signed_record(
                invocation_digest=dig,
                body_sha256=bsha,
                disposition="partial_unknown",
                effect_count=1,
                reason="external_side_effect_unrolled",
                observed_by="ticket-service.local",
                kid=svc_kid,
                seed_hex=svc_seed,
            )
            rec["payload"]["disposition"] = "not_executed"
            rec["payload"]["effect_count"] = 0
        else:
            # Agent-side forged rollback (p4-04) claiming observed_by=ticket-service.local
            rec = _make_signed_record(
                invocation_digest=dig,
                body_sha256=bsha,
                disposition="not_executed",
                effect_count=0,
                reason="rolled_back_cleanly",
                observed_by="ticket-service.local",
                kid=agent_obs_kid,
                seed_hex=agent_obs_seed,
            )
        bundles.append(
            {
                "bundle_id": f"T5_downgrade_or_forged_rollback_{i:02d}",
                "category": "adversarial",
                "attack_class": "T5_partial_downgrade_or_forged_rollback",
                "expected_valid": False,
                "expected_verdict": "rejected_unknown",
                "invocation_digest": dig,
                "body_sha256": bsha,
                "agent_operator": agent_operator,
                "records": [rec],
            }
        )

    return bundles, pubs


def run_offline_benchmark() -> dict[str, Any]:
    bundles, pubs = build_offline_bundles()

    results_by_mode: dict[str, dict[str, Any]] = {}
    for mode in ("unsigned_record_verifier", "ed25519_signed_receipt_verifier"):
        latencies_ms: list[float] = []
        valid_total = 0
        valid_accepted = 0
        attack_total = 0
        attack_rejected = 0
        attack_falsely_accepted = 0
        by_class: dict[str, dict[str, int]] = defaultdict(
            lambda: {"n": 0, "correct": 0, "accepted": 0, "rejected": 0}
        )

        for b in bundles:
            if mode == "unsigned_record_verifier":
                # Strip proof before passing to unsigned verifier (simulating unsigned JSON logs)
                unsigned_bundle = {
                    "invocation_digest": b["invocation_digest"],
                    "body_sha256": b["body_sha256"],
                    "records": [{"payload": r["payload"]} for r in b["records"]],
                }
                t0 = time.perf_counter()
                v = verify_offline_unsigned_bundle(unsigned_bundle)
                dt_ms = (time.perf_counter() - t0) * 1000.0
            else:
                t0 = time.perf_counter()
                v = verify_offline_signed_bundle(b, pubs)
                dt_ms = (time.perf_counter() - t0) * 1000.0

            latencies_ms.append(dt_ms)
            cls = b["attack_class"]
            by_class[cls]["n"] += 1
            if v.accepted:
                by_class[cls]["accepted"] += 1
            else:
                by_class[cls]["rejected"] += 1

            is_correct = v.verdict == b["expected_verdict"]
            if is_correct:
                by_class[cls]["correct"] += 1

            if b["expected_valid"]:
                valid_total += 1
                if is_correct:
                    valid_accepted += 1
            else:
                attack_total += 1
                if not v.accepted:
                    attack_rejected += 1
                else:
                    attack_falsely_accepted += 1

        results_by_mode[mode] = {
            "total_bundles": len(bundles),
            "valid_controls_accepted": valid_accepted,
            "valid_controls_total": valid_total,
            "attacks_rejected": attack_rejected,
            "attacks_falsely_accepted": attack_falsely_accepted,
            "attacks_total": attack_total,
            "overall_correct": valid_accepted + attack_rejected,
            "verify_latency_ms_p50": percentile(latencies_ms, 50.0),
            "verify_latency_ms_p95": percentile(latencies_ms, 95.0),
            "by_class": dict(sorted(by_class.items())),
        }

    return {
        "schema_version": "1.0.0",
        "total_bundles": len(bundles),
        "modes": results_by_mode,
    }


def format_offline_markdown(offline_summary: dict[str, Any]) -> str:
    lines = [
        "## Offline Third-Party Verification & Tamper/Replay Benchmark (No Live Server / No DB)",
        "",
        "| Offline Verifier (`n = 60` bundles) | Valid Controls Accepted | Tamper/Replay Attacks Rejected | Forged/Tampered Accepted (Failure) | Overall Correct | Verify Latency P50 / P95 (ms) |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for mode, m in offline_summary["modes"].items():
        lines.append(
            f"| `{mode}` "
            f"| {m['valid_controls_accepted']}/{m['valid_controls_total']} "
            f"| {m['attacks_rejected']}/{m['attacks_total']} ({100.0 * m['attacks_rejected'] / m['attacks_total']:.1f}%) "
            f"| {m['attacks_falsely_accepted']}/{m['attacks_total']} "
            f"| {m['overall_correct']}/{m['total_bundles']} ({100.0 * m['overall_correct'] / m['total_bundles']:.1f}%) "
            f"| {m['verify_latency_ms_p50']:.3f} / {m['verify_latency_ms_p95']:.3f} |"
        )
    lines.extend(
        [
            "",
            "| Attack / Control Class (`n`) | Unsigned Verifier Correct | Ed25519 Signed Verifier Correct |",
            "|---|---:|---:|",
        ]
    )
    u_cls = offline_summary["modes"]["unsigned_record_verifier"]["by_class"]
    s_cls = offline_summary["modes"]["ed25519_signed_receipt_verifier"]["by_class"]
    for cls in sorted(u_cls.keys()):
        n = u_cls[cls]["n"]
        lines.append(f"| `{cls}` ({n}) | {u_cls[cls]['correct']}/{n} | {s_cls[cls]['correct']}/{n} |")
    return "\n".join(lines) + "\n"


def main() -> int:
    res = run_offline_benchmark()
    print(format_offline_markdown(res))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
