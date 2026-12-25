# Disconnect & Safe-Retry Study Summary

| Slice | Group | Duplicate Writes | Unsafe Partial Retry | Missed Actions (Silent) | False Completion | Unresolved Unknown (0-ticket subcount) | Correct Resolution | Resolvable (S01–S07) | Adversarial/Missing (S08–S12) | Query Latency P50 / P95 (ms) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `slice1_non_idempotent` | `A1_client_retry` | 36/72 | 6/72 | 0/72 | 0/72 | 0/72 (0/72) | 30/72 (41.7%) | 30/42 | 0/30 | 0.01 / 0.03 |
| `slice1_non_idempotent` | `A2_client_abort` | 0/72 | 0/72 | 24/72 | 0/72 | 0/72 (0/72) | 6/72 (8.3%) | 6/42 | 0/30 | 0.01 / 0.02 |
| `slice1_non_idempotent` | `B_proxy_session_logs` | 0/72 | 0/72 | 0/72 | 0/72 | 60/72 (24/72) | 42/72 (58.3%) | 12/42 | 30/30 | 0.42 / 1.64 |
| `slice1_non_idempotent` | `C2_naive_title_lookup` | 6/72 | 6/72 | 6/72 | 6/72 | 0/72 (0/72) | 54/72 (75.0%) | 36/42 | 18/30 | 0.93 / 3.00 |
| `slice1_non_idempotent` | `D_proxy_plus_signed_outcome` | 0/72 | 0/72 | 0/72 | 0/72 | 30/72 (0/72) | 72/72 (100.0%) | 42/42 | 30/30 | 1.05 / 4.53 |
| `slice2_native_idempotency` | `C1_native_idempotency` | 0/72 | 6/72 | 0/72 | 0/72 | 0/72 (0/72) | 66/72 (91.7%) | 42/42 | 24/30 | 0.01 / 0.01 |
| `slice2_native_idempotency` | `D_proxy_plus_signed_outcome` | 0/72 | 0/72 | 0/72 | 0/72 | 30/72 (0/72) | 72/72 (100.0%) | 42/42 | 30/30 | 1.04 / 3.93 |
