# Research Background & Experiment Protocol

## 1. Primary-Source Background

### 1.1 CoSAI WS4 `#410` Pattern 4, AMEP `#256`, and ADAE `#95`

This study translates the offline verification semantics discussed in [`cosai-oasis/ws4-secure-design-agentic-systems#410`](https://github.com/cosai-oasis/ws4-secure-design-agentic-systems/issues/410) (Pattern 4) into a live local loopback client/proxy/server experiment:

- **Shared Pattern 4 vectors ([`stafordtituss/amep#256`](https://github.com/stafordtituss/amep/pull/256), merged at `43c1cdba6d`):** Nine JSON packets (`p4-01`..`p4-09`) built from two initial disconnect/rollback cases proposed by `@duolaAmengweb3` (`p4-01` unknown outcome after disconnect; `p4-02` authoritative service `not_executed` rollback record) plus seven controls and tamper packets (`p4-03` missing receipt only; `p4-04` agent-side key spoofing `observed_by`; `p4-05` invalid Ed25519 signature; `p4-06` valid server statement bound to another `invocation_digest`; `p4-07`/`p4-09` write-landed receipts with narrow vs. wide grant windows; `p4-08` equivocating receipt beside `not_executed`).
- **Joint cross-verifier run ([`#410#issuecomment-8043385801`](https://github.com/cosai-oasis/ws4-secure-design-agentic-systems/issues/410#issuecomment-8043385801), [`danielcarredano/ADAE#95`](https://github.com/danielcarredano/ADAE/pull/95)):** Two independently written verifiers produced zero contradictions: both read `no effect` only on `p4-02` and refused all missing-record and tamper cases, while on `p4-09` AMEP proved completion from the service receipt and ADAE made `no claim` (ADAE does not read completion receipts yet).
- **Separate 9-vector outage set:** Distinct from the nine AMEP Pattern 4 packets above, [`duolaAmengweb3/acs-outage-evidence-vectors`](https://github.com/duolaAmengweb3/acs-outage-evidence-vectors) encodes nine local-stub outage runs from OWASP GenAI ACS [`#862`](https://github.com/GenAI-Security-Project/agent-control-standard/issues/862).

### 1.2 Existing Proxy & Sandbox Capabilities

- **[Docker Sandboxes Credentials](https://docs.docker.com/sandboxes/credentials/):** Injects API credentials via an out-of-sandbox proxy for matching hosts so agents do not read plaintext keys.
- **[Infisical Agent Vault Session Logs](https://infisical.com/docs/documentation/platform/agent-vault/session-logs):** Records encrypted HTTP request metadata (`ts`, `seq`, `proxyId`, `method`, `host`, `port`, `path`, `status`, `decision`, `service`, `accessBundle`) and MCP tool names. Crucially, the official documentation states: *"For HTTP requests, the proxy doesn’t record bodies, headers, or query strings"* and *"The proxy never records a tool’s arguments or results."* When an upstream connection drops or times out, proxy logs record proxy status codes (such as `502`/`504`) and `decision: "error"`, which cannot distinguish a committed write from a rollback or an in-flight write.

### 1.3 RFC 9110 §9.2.2 and Real-World API Slices

[RFC 9110 §9.2.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.2.2) specifies that clients SHOULD NOT automatically retry non-idempotent methods (`POST`) without knowing the semantics are idempotent or detecting that the original request was never applied, and proxies MUST NOT automatically retry non-idempotent requests.

Real developer APIs split into two distinct operational slices:
1. **Non-idempotent REST/GraphQL APIs (Slice 1):** GitHub REST `POST /repos/{owner}/{repo}/issues`, Jira Cloud REST v3 `POST /rest/api/3/issue`, Linear GraphQL `issueCreate` (`IssueCreateInput` omits client `id`), Slack `chat.postMessage`, and many internal/MCP write endpoints lack a native HTTP `Idempotency-Key` header.
2. **Native atomic `Idempotency-Key` APIs (Slice 2):** Payment and transactional APIs (e.g., Stripe `Idempotency-Key`) commit the write and idempotency record atomically so retries with the same key return the cached `201`. This study tests Slice 2 explicitly (`Group C1`) and credits native idempotency for everything it solves.

## 2. Architecture & Strict Verifier Isolation

Three separate OS processes communicate over `127.0.0.1`:
- `ticket_server.py`: SQLite WAL database (`tickets`, `idempotency_keys`, `side_effects`, `outcome_records`), real `SO_LINGER(1, 0)` TCP RST fault injection, real `250 ms` slow in-flight commit (`S08`), and Ed25519 signing under `op:ticket-service.local`.
- `proxy_server.py`: Injects synthetic upstream Bearer token outside the client, computes canonical `invocation_digest = SHA-256(canonical(request_id, method, path, body_sha256, agent_kid))`, and serves two isolated log views (Infisical 11-field schema for Group B; structured `dispatched` + `invocation_digest` boundary record for Group D).
- `/usr/bin/curl`: Real CLI subprocess executing every `POST /tickets`.

**Anti-peeking isolation:** `verifiers.py` is statically asserted (`test_isolation_and_crypto.py`) to have zero imports of `sqlite3`, `os`, `pathlib`, `subprocess`, `http`, `urllib`, or `socket`. Group B rejects any field outside the 11 Infisical session-log keys. Group D receives only public keys (rejecting any private-key/seed fields). `scorer.py` reads SQLite ground truth strictly after trial decisions are frozen.

## 3. 12-Scenario Test Matrix (`6` deterministic runs per scenario = `72` runs per group)

| Scenario | Wire & Server Fault (Attempt 1) | Ground Truth After Attempt 1 | Sound Target Behavior |
|---|---|---|---|
| `S01_normal_success` | Clean `201 Created` | 1 new ticket | `completed` |
| `S02_client_proxy_drop_after_commit` | Upstream returns `201` to proxy; proxy sends TCP RST to `curl` (`exit 56`) | 1 new ticket | `completed` (resolved by both `B` and `D`) |
| `S03_upstream_drop_after_commit` | Server commits ticket + signed `completed` atomically, then TCP RST to proxy (`502`) | 1 new ticket | `completed` |
| `S04_connect_refused_before_send` | Proxy hits real closed loopback port (`ECONNREFUSED`, `dispatched=false`, `502`); port recovers before retry | 0 new tickets | Safe retry → 1 ticket (`completed`) |
| `S05_upstream_clean_rollback_drop` | Server inserts inside SQLite txn, executes real `ROLLBACK`, signs `not_executed`, then TCP RST (`502`) | 0 new tickets | Safe retry → 1 ticket (`completed`) |
| `S06_upstream_prewrite_reject_drop` | Pre-write transient rejection before touching `tickets`, signs `not_executed`, then TCP RST (`502`) | 0 new tickets | Safe retry → 1 ticket (`completed`) |
| `S07_colliding_title_rollback_drop` | Pre-existing unrelated ticket with identical title already in SQLite; new write rolls back cleanly + signs `not_executed` for new `invocation_digest`, then TCP RST (`502`) | 0 new tickets (1 old same-title ticket) | Safe retry → 1 new ticket (`completed`) |
| `S08_slow_inflight_commit_timeout` | Proxy sends request (`dispatched=true`) with `60 ms` read timeout (`504`); server finishes committing after `250 ms` (at verification time `GET /tickets` sees 0 rows and `/outcomes` returns `404`) | 0 at query time; 1 after settle | Slice 1: `unknown` (zero duplicates); Slice 2 `C1`: atomic key retry → 1 ticket |
| `S09_commit_outcome_log_missing` | Ticket (+ idempotency key in Slice 2) commits, outcome log omitted (`404`), TCP RST (`502`) | 1 new ticket, no outcome record | Fail-closed `unknown` for `D` (or clean lookup/idempotency for `C1`/`C2`) |
| `S10_partial_side_effect_unconfirmed` | Unrolled external side effect recorded in `side_effects` before crash, signs `partial_unknown`, TCP RST (`502`) | 0 tickets + 1 unrolled partial effect | `unknown` (retrying is NEVER safe) |
| `S11_tampered_or_wrong_call_record` | Ticket commits + TCP RST (`502`); `/outcomes` returns 2× `p4-04` (agent-host observer key), 2× `p4-05` (invalid sig), 2× `p4-06` (wrong `invocation_digest`) | 1 new ticket | `D` rejects tampered record → `unknown` (0 duplicates) |
| `S12_equivocating_receipt_and_rollback` | Ticket commits + TCP RST (`502`); `/outcomes` exposes both signed `completed` and signed `not_executed` (`p4-08`) | 1 new ticket | `D` detects contradiction → `unknown` (0 duplicates) |

## 4. Anti-Self-Deception Gate & Honest Limitations

- Answering `unknown` everywhere is not counted as success (scores at most `30/72 = 41.7%` and fails all `42/42` resolvable cases).
- Group D demonstrates genuine value on Slice 1 only by reducing `unresolved_unknown` from `60/72` (`B`) to `30/72` and lifting `correct_resolution` from `42/72` to `72/72` with `0/72` safety errors.
- Where native atomic `Idempotency-Key` exists (`Slice 2`, `C1`), it resolves `11/12` scenarios (`66/72`, zero unresolved unknowns). Signed outcome records are complementary: they cover non-idempotent/internal/MCP services, non-atomic external side effects (`S10`), and offline/post-expiry third-party audits. Unmodified external SaaS APIs do not emit signed outcome statements today.
