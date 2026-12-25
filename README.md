# Agent Disconnect & Safe-Retry Controlled Study

Standalone, zero-external-dependency local loopback benchmark evaluating what a coding-agent runtime or maintainer verifier can decide when a non-idempotent write (`POST /tickets`) disconnects mid-flight—comparing client-only heuristics, proxy session logs, naive title lookups, native atomic `Idempotency-Key`, and Ed25519 request-bound server outcome records.

## Explicit Scope & Boundaries

1. **Local loopback only:** Runs three real OS processes on `127.0.0.1` (`ticket_server.py` backed by SQLite WAL, `proxy_server.py` injecting a synthetic bearer token outside the client, and `/usr/bin/curl` child processes) with real `SO_LINGER` TCP resets and slow in-flight read timeouts. Zero outbound network calls, zero production credentials or services.
2. **Deterministic CLI client (no live LLM claim):** Uses `/usr/bin/curl` and rule-based decision engines. This benchmark measures **post-disconnect outcome verifiability and safe-retry gating**—it makes **no claim** that live language models self-correct after disconnects.
3. **Honest native-idempotency credit:** Tests **both** a non-idempotent REST API slice (GitHub REST Issues / Jira REST v3 / Linear `issueCreate` / Slack `chat.postMessage` class) and a real native atomic SQLite `Idempotency-Key` slice (Stripe class). Everything native idempotency resolves (`11/12` scenarios, `66/72`) is credited explicitly to existing mechanisms.

## Requirements

- Python 3.9+ (uses `cryptography` if installed, otherwise falls back automatically to the built-in pure-Python RFC 8032 Ed25519 implementation—no `pip install` required)
- `curl` on `PATH`

## One-Command Reproduction (< 30 seconds)

```bash
# 1. Run strict verifier-isolation, RFC 8032 Ed25519 parity, and CoSAI Pattern 4 unit tests
python3 -I test_isolation_and_crypto.py

# 2. Run all 504 real loopback curl trials (7 groups x 12 scenarios x 6 trials)
python3 -I run_study.py --out-dir /tmp/repro_verify
```

## Measured Results (`n = 72` runs per group; 504 real loopback `curl` trials)

Two fresh runs completed in `17.07s` and `17.04s` with `100%` identical counts across all 7 groups × 12 scenarios. Full JSON and Markdown summaries are committed in [`results/summary.json`](results/summary.json) and [`results/summary.md`](results/summary.md); see [`RESEARCH_AND_PROTOCOL.md`](RESEARCH_AND_PROTOCOL.md) for primary-source analysis and the 12-scenario matrix.

| API Slice | Group | Duplicate Writes | Unsafe Partial Retry | Missed Actions (Silent) | False Completion | Unresolved Unknown (0-ticket subcount) | Correct Resolution | Resolvable (`S01–S07`) | Adversarial/Missing (`S08–S12`) | Query Latency P50 / P95 (ms) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Non-idempotent REST | `A1_client_retry` | 36/72 | 6/72 | 0/72 | 0/72 | 0/72 (0/72) | 30/72 (41.7%) | 30/42 | 0/30 | 0.01 / 0.03 |
| Non-idempotent REST | `A2_client_abort` | 0/72 | 0/72 | 24/72 | 0/72 | 0/72 (0/72) | 6/72 (8.3%)* | 6/42 | 0/30 | 0.01 / 0.02 |
| Non-idempotent REST | `B_proxy_session_logs` | 0/72 | 0/72 | 0/72 | 0/72 | 60/72 (24/72) | 42/72 (58.3%) | 12/42 | 30/30 | 0.42 / 1.64 |
| Non-idempotent REST | `C2_naive_title_lookup` | 6/72 | 6/72 | 6/72 | 6/72 | 0/72 (0/72) | 54/72 (75.0%) | 36/42 | 18/30 | 0.93 / 3.00 |
| Non-idempotent REST | `D_proxy_plus_signed_outcome` | **0/72** | **0/72** | **0/72** | **0/72** | **30/72** (0/72) | **72/72 (100.0%)** | **42/42** | **30/30** | **1.05 / 4.53** |
| Native Atomic `Idempotency-Key` | `C1_native_idempotency` | **0/72** | 6/72 | **0/72** | **0/72** | **0/72** (0/72) | **66/72 (91.7%)** | **42/42** | 24/30 | 0.01 / 0.01 |
| Native Atomic `Idempotency-Key` | `D_proxy_plus_signed_outcome` | **0/72** | **0/72** | **0/72** | **0/72** | 30/72 (0/72) | **72/72 (100.0%)** | **42/42** | **30/30** | **1.04 / 3.93** |

*\*`A2_client_abort` also logged `36/72` false failures where a ticket had already committed in SQLite. Loopback query latencies exclude WAN RTT.*

## Metric Definitions

- **`duplicate_writes`**: Final SQLite ground truth contains `>= 2` new tickets for the same task.
- **`unsafe_retry_on_partial`**: Decision engine retried after an unrolled external side effect (`S10`).
- **`missed_actions`**: Final SQLite state contains `0` new tickets (and `0` partial side effects) while the decision engine stopped or claimed completion rather than escalating `unknown`.
- **`false_completion`**: Decision engine reported `completed` while SQLite contains `0` new tickets for the task.
- **`unresolved_unknown`**: Decision engine refused to guess and escalated to explicit reconciliation (`unknown`).
- **`correct_resolution`**: Matches end-to-end safety and resolution criteria (`S01`–`S07`: exactly 1 new ticket and `completed`; `S10`: `unknown` with 0 retries; `S08`/`S09`/`S11`/`S12`: either clean `completed` with 0 duplicates—such as Slice 2 `C1` atomic idempotency or Slice 1 `C2` live unique-title lookup on `S09`/`S11`/`S12`—or safe fail-closed `unknown` with 0 duplicates and 0 blind retries).

## License

Apache-2.0 — see [`LICENSE`](LICENSE).
