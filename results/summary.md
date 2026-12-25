# Disconnect & Safe-Retry Study Summary

## Online Loopback Benchmark (`n = 72` runs per group; 8 arms × 12 scenarios × 6 reps = 576 trials)

| Slice | Group | Definite Decisions | Left Unresolved (Safe Pause) | Unsafe Actions | Duplicate Writes | Unsafe Partial Retry | Missed Actions (Silent) | False Completion | Non-Tamper Slice (`S01–S10,S12`, `n=66`): Def / Unres / Unsafe | Query Latency P50 / P95 (ms) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `slice1_non_idempotent` | `A1_client_retry` | 30/72 | 0/72 | 42/72 | 36/72 | 6/72 | 0/72 | 0/72 | 30 / 0 / 36 | 0.01 / 0.02 |
| `slice1_non_idempotent` | `A2_client_abort` | 6/72 | 0/72 | 24/72 | 0/72 | 0/72 | 24/72 | 0/72 | 6 / 0 / 24 | 0.01 / 0.01 |
| `slice1_non_idempotent` | `B_proxy_session_logs` | 12/72 | 60/72 | 0/72 | 0/72 | 0/72 | 0/72 | 0/72 | 12 / 54 / 0 | 0.42 / 2.11 |
| `slice1_non_idempotent` | `C2_naive_title_lookup` | 54/72 | 0/72 | 18/72 | 6/72 | 6/72 | 6/72 | 6/72 | 48 / 0 / 18 | 0.95 / 5.16 |
| `slice1_non_idempotent` | `D0_proxy_plus_unsigned_lookup` | 42/72 | 26/72 | 4/72 | 4/72 | 0/72 | 0/72 | 0/72 | 42 / 24 / 0 | 0.99 / 2.35 |
| `slice1_non_idempotent` | `D_proxy_plus_signed_outcome` | 42/72 | 30/72 | 0/72 | 0/72 | 0/72 | 0/72 | 0/72 | 42 / 24 / 0 | 1.04 / 3.76 |
| `slice2_native_idempotency` | `C1_native_idempotency` | 66/72 | 0/72 | 6/72 | 0/72 | 6/72 | 0/72 | 0/72 | 60 / 0 / 6 | 0.01 / 0.02 |
| `slice2_native_idempotency` | `D_proxy_plus_signed_outcome` | 42/72 | 30/72 | 0/72 | 0/72 | 0/72 | 0/72 | 0/72 | 42 / 24 / 0 | 1.02 / 3.63 |

## Offline Third-Party Verification & Tamper/Replay Benchmark (No Live Server / No DB)

| Offline Verifier (`n = 60` bundles) | Valid Controls Accepted | Tamper/Replay Attacks Rejected | Forged/Tampered Accepted (Failure) | Overall Correct | Verify Latency P50 / P95 (ms) |
|---|---:|---:|---:|---:|---:|
| `unsigned_record_verifier` | 20/20 | 4/40 (10.0%) | 36/40 | 24/60 (40.0%) | 0.000 / 0.001 |
| `ed25519_signed_receipt_verifier` | 20/20 | 40/40 (100.0%) | 0/40 | 60/60 (100.0%) | 0.036 / 0.042 |

| Attack / Control Class (`n`) | Unsigned Verifier Correct | Ed25519 Signed Verifier Correct |
|---|---:|---:|
| `T1_forged_completion_status` (8) | 0/8 | 8/8 |
| `T2_tampered_payload_mutation` (8) | 0/8 | 8/8 |
| `T3a_cross_request_replay_raw` (4) | 4/4 | 4/4 |
| `T3b_cross_request_replay_rewritten_digest` (4) | 0/4 | 4/4 |
| `T4_wrong_pubkey_or_missing_sig` (8) | 0/8 | 8/8 |
| `T5_partial_downgrade_or_forged_rollback` (8) | 0/8 | 8/8 |
| `V1_valid_completed` (10) | 10/10 | 10/10 |
| `V2_valid_not_executed` (10) | 10/10 | 10/10 |
