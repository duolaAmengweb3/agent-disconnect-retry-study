# Agent Disconnect & Safe-Retry Controlled Study

Standalone, zero-external-dependency local loopback benchmark evaluating what a coding-agent runtime or maintainer verifier can decide when a non-idempotent write (`POST /tickets`) disconnects mid-flight—comparing client-only heuristics, proxy session logs, naive title lookups, native atomic `Idempotency-Key`, **unsigned request-bound server lookups (Arm 8 ablation)**, and **Ed25519 request-bound signed receipts**, both online and in an **offline third-party tamper/replay verification suite**.

## Explicit Scope & Boundaries

1. **Local loopback only:** Runs three real OS processes on `127.0.0.1` (`ticket_server.py` backed by SQLite WAL, `proxy_server.py` injecting a synthetic bearer token outside the client, and `/usr/bin/curl` child processes) with real `SO_LINGER` TCP resets and slow in-flight read timeouts. Zero outbound network calls, zero production credentials or services.
2. **Deterministic CLI client (no live LLM claim):** Uses `/usr/bin/curl` and rule-based decision engines. This benchmark measures **post-disconnect outcome verifiability and safe-retry gating**—it makes **no claim** that live language models self-correct after disconnects.
3. **Honest native-idempotency credit:** Tests **both** a non-idempotent REST API slice (GitHub REST Issues / Jira REST v3 / Linear `issueCreate` / Slack `chat.postMessage` class) and a real native atomic SQLite `Idempotency-Key` slice (Stripe class). Everything native idempotency resolves (`11/12` scenarios, `66/72`) is credited explicitly to existing mechanisms.
4. **Honest signature ablation:** Arm 8 (`D0_proxy_plus_unsigned_lookup`) isolates what request-bound server records contribute without cryptography. On trusted, non-tampered online lookups (`S01`–`S10`, `S12`, `n = 66`), unsigned server lookup achieves the **exact same online result** as signed receipts (`42` definite / `24` safe pause / `0` unsafe). **Online decision gains over proxy logs (`12 → 42`) come from request-bound authoritative server records, not Ed25519 signatures.** Signatures add value specifically under adversarial/intermediary tampering (`S11`: `0/6` vs `4/6` duplicates) and **offline third-party verification without live DB access** (`40/40` vs `4/40` tamper/replay attacks rejected).

## Requirements

- Python 3.9+ (uses `cryptography` if installed, otherwise falls back automatically to the built-in pure-Python RFC 8032 Ed25519 implementation—no `pip install` required)
- `curl` on `PATH`

## One-Command Reproduction (< 30 seconds)

```bash
# 1. Run strict verifier-isolation, RFC 8032 Ed25519 parity, ablation, and offline tamper unit tests
python3 -I test_isolation_and_crypto.py

# 2. Run all 576 real loopback curl trials (8 arms x 12 scenarios x 6 trials) + 60 offline bundles
python3 -I run_study.py --out-dir /tmp/repro_verify
```

## Measured Results

### 1. Online Loopback Benchmark (`n = 72` runs per group; 576 real loopback `curl` trials)

Full JSON and Markdown summaries are committed in [`results/summary.json`](results/summary.json) and [`results/summary.md`](results/summary.md); see [`RESEARCH_AND_PROTOCOL.md`](RESEARCH_AND_PROTOCOL.md) for primary-source analysis and the 12-scenario matrix.

| API Slice | Group | Definite Decisions | Left Unresolved (Safe Pause) | Unsafe Actions | Duplicate Writes | Unsafe Partial Retry | Silent Missed | False Complete | Non-Tamper Slice (`S01–S10,S12`, `n=66`): Def / Unres / Unsafe | Query Latency P50 / P95 (ms) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Non-idempotent REST | `A1_client_retry` | 30/72 | 0/72 | 42/72 | 36/72 | 6/72 | 0/72 | 0/72 | 30 / 0 / 36 | 0.01 / 0.02 |
| Non-idempotent REST | `A2_client_abort` | 6/72 | 0/72 | 24/72* | 0/72 | 0/72 | 24/72 | 0/72 | 6 / 0 / 24 | 0.01 / 0.01 |
| Non-idempotent REST | `B_proxy_session_logs` | 12/72 | 60/72 | 0/72 | 0/72 | 0/72 | 0/72 | 0/72 | 12 / 54 / 0 | 0.42 / 2.11 |
| Non-idempotent REST | `C2_naive_title_lookup` | 54/72 | 0/72 | 18/72 | 6/72 | 6/72 | 6/72 | 6/72 | 48 / 0 / 18 | 0.95 / 5.16 |
| Non-idempotent REST | **`D0_proxy_plus_unsigned_lookup`** | **42/72** | **26/72** | **4/72** | **4/72** | 0/72 | 0/72 | 0/72 | **42 / 24 / 0** | 0.99 / 2.35 |
| Non-idempotent REST | **`D_proxy_plus_signed_outcome`** | **42/72** | **30/72** | **0/72** | **0/72** | **0/72** | **0/72** | **0/72** | **42 / 24 / 0** | 1.04 / 3.76 |
| Native Atomic `Idempotency-Key` | `C1_native_idempotency` | **66/72** | 0/72 | 6/72 | 0/72 | 6/72 | 0/72 | 0/72 | 60 / 0 / 6 | 0.01 / 0.02 |
| Native Atomic `Idempotency-Key` | `D_proxy_plus_signed_outcome` | 42/72 | 30/72 | 0/72 | 0/72 | 0/72 | 0/72 | 0/72 | 42 / 24 / 0 | 1.02 / 3.63 |

*\*`A2_client_abort` also logged `36/72` false failures where a ticket had already committed in SQLite. Loopback query latencies exclude WAN RTT.*

### 2. Offline Third-Party Verification & Tamper/Replay Benchmark (`n = 60` bundles, no live server / no DB)

Evaluated via [`offline_verify_bench.py`](offline_verify_bench.py) across 20 valid controls (`10` completed + `10` rollback) and 40 adversarial bundles across 5 tamper/replay classes:

| Offline Verifier (`n = 60`) | Valid Controls Accepted | Tamper/Replay Attacks Rejected | Forged/Tampered Accepted | Overall Correct | Verify Latency P50 / P95 (ms) |
|---|---:|---:|---:|---:|---:|
| `unsigned_record_verifier` | 20/20 | 4/40 (10.0%) | 36/40 | 24/60 (40.0%) | 0.000 / 0.001 |
| `ed25519_signed_receipt_verifier` | 20/20 | **40/40 (100.0%)** | **0/40** | **60/60 (100.0%)** | **0.036 / 0.042** |

Per-class breakdown (`unsigned` vs `Ed25519 signed`): `T1_forged_completion_status` (`0/8` vs `8/8`), `T2_tampered_payload_mutation` (`0/8` vs `8/8`), `T3a_cross_request_replay_raw` (`4/4` vs `4/4`), `T3b_cross_request_replay_rewritten_digest` (`0/4` vs `4/4`), `T4_wrong_pubkey_or_missing_sig` (`0/8` vs `8/8`), `T5_partial_downgrade_or_forged_rollback` (`0/8` vs `8/8`).

## Metric Definitions

- **`definite_decisions`**: Trial resolved cleanly as `completed` with exactly `1` new ticket, `0` partial side effects, and `0` duplicates.
- **`left_unresolved` (`unresolved_unknown`)**: Decision engine refused to guess and escalated to explicit reconciliation (`unknown`).
- **`unsafe_actions`**: Trial suffered at least one state/reporting safety error (`duplicate_writes`, `unsafe_retry_on_partial`, `missed_actions`, or `false_completion`).
- **`duplicate_writes`**: Final SQLite ground truth contains `>= 2` new tickets for the same task.
- **`unsafe_retry_on_partial`**: Decision engine retried after an unrolled external side effect (`S10`).
- **`missed_actions`**: Final SQLite state contains `0` new tickets (and `0` partial side effects) while the decision engine stopped or claimed completion rather than escalating `unknown`.
- **`false_completion`**: Decision engine reported `completed` while SQLite contains `0` new tickets for the task.

## License

Apache-2.0 — see [`LICENSE`](LICENSE).
