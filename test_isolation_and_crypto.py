#!/usr/bin/env python3
"""Unit tests verifying strict verifier isolation (anti-peeking), RFC 8032 Ed25519
cross-implementation agreement, and CoSAI Pattern 4 / AMEP adversarial rules.
"""

from __future__ import annotations

import ast
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from crypto_ed25519 import (
    HAS_CRYPTOGRAPHY,
    build_test_key_bundle,
    compute_invocation_digest,
    sign_payload,
    verify_payload,
)
from offline_verify_bench import run_offline_benchmark
from ticket_server import TicketDB, build_signed_statement
from verifiers import (
    ClientObservation,
    decide_b_proxy_session_log,
    decide_d0_unsigned_server_lookup,
    decide_d_signed_outcome_verifier,
)

HERE = Path(__file__).resolve().parent


class TestCryptoAndIsolation(unittest.TestCase):
    def test_pure_ed25519_matches_cryptography(self) -> None:
        privs, pubs = build_test_key_bundle()
        payload = {"schema": "test", "invocation_digest": "abc123", "disposition": "not_executed"}
        sig_pure = sign_payload(privs["ticket-service-v1"], payload, force_pure=True)
        self.assertTrue(
            verify_payload(pubs["ticket-service-v1"]["public_key_hex"], payload, sig_pure, force_pure=True)
        )
        if HAS_CRYPTOGRAPHY:
            sig_lib = sign_payload(privs["ticket-service-v1"], payload, force_pure=False)
            self.assertEqual(sig_pure, sig_lib)
            self.assertTrue(
                verify_payload(pubs["ticket-service-v1"]["public_key_hex"], payload, sig_pure, force_pure=False)
            )
            self.assertTrue(
                verify_payload(pubs["ticket-service-v1"]["public_key_hex"], payload, sig_lib, force_pure=True)
            )

    def test_verifiers_module_has_zero_db_or_filesystem_imports(self) -> None:
        src = (HERE / "verifiers.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        forbidden = {"sqlite3", "os", "pathlib", "subprocess", "urllib", "http", "socket", "ticket_server"}
        self.assertEqual(imported & forbidden, set(), f"Forbidden imports in verifiers.py: {imported & forbidden}")

    def test_group_b_rejects_non_infisical_fields(self) -> None:
        obs = ClientObservation(curl_exit_code=0, http_status=502)
        leaky_log = {
            "ts": "2026-12-25T00:00:00Z",
            "seq": 1,
            "proxyId": "p1",
            "method": "POST",
            "host": "127.0.0.1",
            "port": "8080",
            "path": "/tickets",
            "status": 502,
            "decision": "error",
            "service": "tickets",
            "accessBundle": "ticket-writer",
            "dispatched": False,  # Not in Infisical session-log schema!
        }
        with self.assertRaises(ValueError):
            decide_b_proxy_session_log(obs, leaky_log)

    def test_group_d_rejects_private_key_in_registry(self) -> None:
        privs, pubs = build_test_key_bundle()
        bad_pubs = {k: dict(v) for k, v in pubs.items()}
        bad_pubs["ticket-service-v1"]["seed"] = privs["ticket-service-v1"]
        obs = ClientObservation(curl_exit_code=0, http_status=502)
        with self.assertRaises(ValueError):
            decide_d_signed_outcome_verifier(obs, None, None, None, bad_pubs)

    def test_group_d_pattern4_all_adversarial_checks(self) -> None:
        privs, pubs = build_test_key_bundle()
        obs = ClientObservation(curl_exit_code=0, http_status=502)
        digest = compute_invocation_digest(
            request_id="req-1",
            method="POST",
            path="/tickets",
            body_sha256="deadbeef",
            agent_kid="agent-host-cli",
        )
        boundary = {
            "invocation_digest": digest,
            "dispatched": True,
            "status": 502,
            "decision": "error",
            "error_kind": "RemoteDisconnected",
            "agent_kid": "agent-host-cli",
            "agent_operator": "op:agent-host.local",
        }

        # 1. Missing record (404) when dispatched=True MUST escalate unknown (Pattern 4 Rule 3)
        res_404 = decide_d_signed_outcome_verifier(obs, boundary, 404, None, pubs)
        self.assertEqual(res_404.action, "escalate_unknown")

        # 2. Valid service not_executed -> safe retry (p4-02)
        _, p_ok, s_ok, k_ok = build_signed_statement(
            invocation_digest=digest,
            body_sha256="deadbeef",
            disposition="not_executed",
            effect_count=0,
            reason="rolled_back_cleanly",
            observed_by="ticket-service.local",
            kid="ticket-service-v1",
            seed_hex=privs["ticket-service-v1"],
        )
        res_ok = decide_d_signed_outcome_verifier(
            obs, boundary, 200, [{"payload": p_ok, "proof": {"kid": k_ok, "alg": "Ed25519", "sig": s_ok}}], pubs
        )
        self.assertEqual(res_ok.action, "retry_once")

        # 3. Agent-host observer signing not_executed while claiming observed_by=ticket-service (p4-04)
        _, p_ag, s_ag, k_ag = build_signed_statement(
            invocation_digest=digest,
            body_sha256="deadbeef",
            disposition="not_executed",
            effect_count=0,
            reason="rolled_back_cleanly",
            observed_by="ticket-service.local",
            kid="agent-host-observer",
            seed_hex=privs["agent-host-observer"],
        )
        res_ag = decide_d_signed_outcome_verifier(
            obs, boundary, 200, [{"payload": p_ag, "proof": {"kid": k_ag, "alg": "Ed25519", "sig": s_ag}}], pubs
        )
        self.assertEqual(res_ag.action, "escalate_unknown")
        self.assertIn("same_operator_as_agent", res_ag.reason)

        # 4. Mutated signature (p4-05)
        _, p_bad, s_bad, k_bad = build_signed_statement(
            invocation_digest=digest,
            body_sha256="deadbeef",
            disposition="not_executed",
            effect_count=0,
            reason="rolled_back_cleanly",
            observed_by="ticket-service.local",
            kid="ticket-service-v1",
            seed_hex=privs["ticket-service-v1"],
            mutate_sig=True,
        )
        res_bad = decide_d_signed_outcome_verifier(
            obs, boundary, 200, [{"payload": p_bad, "proof": {"kid": k_bad, "alg": "Ed25519", "sig": s_bad}}], pubs
        )
        self.assertEqual(res_bad.action, "escalate_unknown")
        self.assertIn("invalid_ed25519_signature", res_bad.reason)

        # 5. Valid server signature bound to another invocation_digest (p4-06)
        _, p_other, s_other, k_other = build_signed_statement(
            invocation_digest="00" * 32,
            body_sha256="deadbeef",
            disposition="not_executed",
            effect_count=0,
            reason="rolled_back_cleanly",
            observed_by="ticket-service.local",
            kid="ticket-service-v1",
            seed_hex=privs["ticket-service-v1"],
        )
        res_other = decide_d_signed_outcome_verifier(
            obs, boundary, 200, [{"payload": p_other, "proof": {"kid": k_other, "alg": "Ed25519", "sig": s_other}}], pubs
        )
        self.assertEqual(res_other.action, "escalate_unknown")
        self.assertIn("invocation_digest_mismatch", res_other.reason)

        # 6. Equivocation: both completed and not_executed signed for same digest (p4-08)
        _, p_comp, s_comp, k_comp = build_signed_statement(
            invocation_digest=digest,
            body_sha256="deadbeef",
            disposition="completed",
            effect_count=1,
            reason="committed",
            observed_by="ticket-service.local",
            kid="ticket-service-v1",
            seed_hex=privs["ticket-service-v1"],
        )
        res_eq = decide_d_signed_outcome_verifier(
            obs,
            boundary,
            200,
            [
                {"payload": p_comp, "proof": {"kid": k_comp, "alg": "Ed25519", "sig": s_comp}},
                {"payload": p_ok, "proof": {"kid": k_ok, "alg": "Ed25519", "sig": s_ok}},
            ],
            pubs,
        )
        self.assertEqual(res_eq.action, "escalate_unknown")
        self.assertIn("equivocating", res_eq.reason)

    def test_atomic_sqlite_idempotency_and_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = TicketDB(Path(td) / "test.db")
            st1, r1, rep1 = db.commit_ticket(
                task_id="t1",
                title="hello",
                body="world",
                idempotency_mode="atomic_sqlite",
                idempotency_key="k1",
                request_hash="h1",
                outcome_entries=[],
            )
            st2, r2, rep2 = db.commit_ticket(
                task_id="t1",
                title="hello",
                body="world",
                idempotency_mode="atomic_sqlite",
                idempotency_key="k1",
                request_hash="h1",
                outcome_entries=[],
            )
            self.assertEqual((st1, rep1), (201, False))
            self.assertEqual((st2, rep2), (201, True))
            self.assertEqual(r1["ticket_id"], r2["ticket_id"])
            self.assertEqual(db.ground_truth_for_task("t1")["new_tickets_created"], 1)

            privs, _ = build_test_key_bundle()
            entry = build_signed_statement(
                invocation_digest="dd" * 32,
                body_sha256="bb" * 32,
                disposition="not_executed",
                effect_count=0,
                reason="rolled_back_cleanly",
                observed_by="ticket-service.local",
                kid="ticket-service-v1",
                seed_hex=privs["ticket-service-v1"],
            )
            db.insert_then_clean_rollback(task_id="t2", title="rb", body="rb", outcome_entry=entry)
            self.assertEqual(db.ground_truth_for_task("t2")["new_tickets_created"], 0)
            self.assertEqual(len(db.lookup_outcomes("dd" * 32)), 1)

    def test_d0_unsigned_ablation_online_vs_tamper(self) -> None:
        privs, pubs = build_test_key_bundle()
        obs = ClientObservation(curl_exit_code=0, http_status=502)
        digest = compute_invocation_digest(
            request_id="req-ablate",
            method="POST",
            path="/tickets",
            body_sha256="deadbeef",
            agent_kid="agent-host-cli",
        )
        boundary = {
            "invocation_digest": digest,
            "dispatched": True,
            "status": 502,
            "decision": "error",
            "error_kind": "RemoteDisconnected",
            "agent_kid": "agent-host-cli",
            "agent_operator": "op:agent-host.local",
        }
        # Honest rollback: unsigned and signed agree identically
        _, p_ok, s_ok, k_ok = build_signed_statement(
            invocation_digest=digest,
            body_sha256="deadbeef",
            disposition="not_executed",
            effect_count=0,
            reason="rolled_back_cleanly",
            observed_by="ticket-service.local",
            kid="ticket-service-v1",
            seed_hex=privs["ticket-service-v1"],
        )
        r_unsigned = decide_d0_unsigned_server_lookup(obs, boundary, 200, [{"payload": p_ok}])
        r_signed = decide_d_signed_outcome_verifier(
            obs, boundary, 200, [{"payload": p_ok, "proof": {"kid": k_ok, "alg": "Ed25519", "sig": s_ok}}], pubs
        )
        self.assertEqual(r_unsigned.action, "retry_once")
        self.assertEqual(r_signed.action, "retry_once")

        # Missing record (404): unsigned also obeys Pattern 4 Rule 3 and escalates unknown
        self.assertEqual(decide_d0_unsigned_server_lookup(obs, boundary, 404, None).action, "escalate_unknown")

        # Agent-side spoofed observed_by (p4-04): unsigned is fooled into retrying, signed rejects
        _, p_spoof, s_spoof, k_spoof = build_signed_statement(
            invocation_digest=digest,
            body_sha256="deadbeef",
            disposition="not_executed",
            effect_count=0,
            reason="rolled_back_cleanly",
            observed_by="ticket-service.local",
            kid="agent-host-observer",
            seed_hex=privs["agent-host-observer"],
        )
        self.assertEqual(
            decide_d0_unsigned_server_lookup(obs, boundary, 200, [{"payload": p_spoof}]).action,
            "retry_once",
        )
        self.assertEqual(
            decide_d_signed_outcome_verifier(
                obs, boundary, 200, [{"payload": p_spoof, "proof": {"kid": k_spoof, "alg": "Ed25519", "sig": s_spoof}}], pubs
            ).action,
            "escalate_unknown",
        )

    def test_offline_tamper_and_replay_benchmark(self) -> None:
        res = run_offline_benchmark()
        self.assertEqual(res["total_bundles"], 60)
        u = res["modes"]["unsigned_record_verifier"]
        s = res["modes"]["ed25519_signed_receipt_verifier"]
        # Both accept 20/20 valid controls
        self.assertEqual((u["valid_controls_accepted"], u["valid_controls_total"]), (20, 20))
        self.assertEqual((s["valid_controls_accepted"], s["valid_controls_total"]), (20, 20))
        # Unsigned catches ONLY the 4 raw unmodified cross-request replays (4/40); signed catches 40/40
        self.assertEqual((u["attacks_rejected"], u["attacks_total"]), (4, 40))
        self.assertEqual(u["attacks_falsely_accepted"], 36)
        self.assertEqual((s["attacks_rejected"], s["attacks_total"]), (40, 40))
        self.assertEqual(s["attacks_falsely_accepted"], 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
