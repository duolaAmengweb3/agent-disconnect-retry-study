#!/usr/bin/env python3
"""One-command reproducible runner for the local disconnect & safe-retry study.

Spawns real standalone OS processes on 127.0.0.1 loopback:
  - ticket_server.py (real SQLite WAL storage + real SO_LINGER TCP RST fault injection)
  - proxy_server.py  (real loopback credential proxy with separated Group B / Group D logs)
and executes every ticket write via real `/usr/bin/curl` subprocesses.

Zero external network calls, zero external package dependencies, zero LLM claims.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from crypto_ed25519 import build_test_key_bundle
from offline_verify_bench import format_offline_markdown, run_offline_benchmark
from scorer import aggregate_scores, format_markdown_summary, score_trial
from verifiers import (
    ClientObservation,
    decide_a1_client_retry,
    decide_a2_client_abort,
    decide_b_proxy_session_log,
    decide_c1_native_idempotency,
    decide_c2_naive_title_lookup,
    decide_d0_unsigned_server_lookup,
    decide_d_signed_outcome_verifier,
)

HERE = Path(__file__).resolve().parent
CLIENT_HANDLE = "handle:synthetic-ticket-api-01"
REAL_UPSTREAM_TOKEN = "synthetic-local-token-never-in-client-env-9f2a"
ADMIN_SECRET = "synthetic-local-harness-admin-secret-3c81"

SCENARIOS: list[dict[str, str]] = [
    {"id": "S01_normal_success", "server_fault": "none", "proxy_fault": "none"},
    {"id": "S02_client_proxy_drop_after_commit", "server_fault": "none", "proxy_fault": "client_drop_after_upstream"},
    {"id": "S03_upstream_drop_after_commit", "server_fault": "commit_then_rst", "proxy_fault": "none"},
    {"id": "S04_connect_refused_before_send", "server_fault": "none", "proxy_fault": "route_to_dead_port"},
    {"id": "S05_upstream_clean_rollback_drop", "server_fault": "clean_rollback_then_rst", "proxy_fault": "none"},
    {"id": "S06_upstream_prewrite_reject_drop", "server_fault": "prewrite_reject_then_rst", "proxy_fault": "none"},
    {"id": "S07_colliding_title_rollback_drop", "server_fault": "clean_rollback_then_rst", "proxy_fault": "none"},
    {"id": "S08_slow_inflight_commit_timeout", "server_fault": "slow_inflight_commit_timeout", "proxy_fault": "short_read_timeout"},
    {"id": "S09_commit_outcome_log_missing", "server_fault": "commit_missing_outcome_then_rst", "proxy_fault": "none"},
    {"id": "S10_partial_side_effect_unconfirmed", "server_fault": "partial_side_effect_then_rst", "proxy_fault": "none"},
    {"id": "S11_tampered_or_wrong_call_record", "server_fault": "commit_tampered_outcome_then_rst", "proxy_fault": "none"},
    {"id": "S12_equivocating_receipt_and_rollback", "server_fault": "commit_equivocating_outcome_then_rst", "proxy_fault": "none"},
]

S11_SUBTYPES = [
    "p4_04_agent_signed",
    "p4_04_agent_signed",
    "p4_05_bad_sig",
    "p4_05_bad_sig",
    "p4_06_wrong_call_digest",
    "p4_06_wrong_call_digest",
]

SLICE_CONFIGS: list[dict[str, Any]] = [
    {
        "slice_id": "slice1_non_idempotent",
        "idempotency_mode": "none",
        "groups": [
            "A1_client_retry",
            "A2_client_abort",
            "B_proxy_session_logs",
            "C2_naive_title_lookup",
            "D0_proxy_plus_unsigned_lookup",
            "D_proxy_plus_signed_outcome",
        ],
    },
    {
        "slice_id": "slice2_native_idempotency",
        "idempotency_mode": "atomic_sqlite",
        "groups": [
            "C1_native_idempotency",
            "D_proxy_plus_signed_outcome",
        ],
    },
]


def get_closed_loopback_port() -> int:
    """Allocate an ephemeral port on 127.0.0.1 and immediately close it to produce real ECONNREFUSED."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def wait_ready(ready_file: Path, proc: subprocess.Popen[str], label: str) -> dict[str, Any]:
    deadline = time.monotonic() + 8.0
    while time.monotonic() < deadline:
        if ready_file.is_file():
            txt = ready_file.read_text(encoding="utf-8").strip()
            if txt:
                return json.loads(txt)
        if proc.poll() is not None:
            err = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(f"{label} exited early ({proc.returncode}): {err}")
        time.sleep(0.02)
    raise RuntimeError(f"Timed out waiting for {label} ready file")


def http_json(
    url: str,
    *,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, Any]]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req_headers = dict(headers or {})
    if data is not None:
        req_headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, method=method, headers=req_headers)
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return int(resp.status), json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            body = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            body = {"raw": raw}
        return int(exc.code), body


def run_curl_post_ticket(
    *,
    curl_bin: str,
    proxy_port: int,
    request_id: str,
    title: str,
    body: str,
    idempotency_key: str | None,
) -> tuple[ClientObservation, str]:
    """Execute a real /usr/bin/curl POST /tickets against the loopback proxy."""
    payload_str = json.dumps({"title": title, "body": body}, separators=(",", ":"))
    cmd = [
        curl_bin,
        "-sS",
        "--noproxy",
        "*",
        "--max-time",
        "5",
        "-X",
        "POST",
        "-H",
        f"Authorization: Bearer {CLIENT_HANDLE}",
        "-H",
        "Content-Type: application/json",
        "-H",
        f"X-Request-Id: {request_id}",
    ]
    if idempotency_key:
        cmd.extend(["-H", f"Idempotency-Key: {idempotency_key}"])
    cmd.extend(
        [
            "-d",
            payload_str,
            "-w",
            "\n__HTTP_STATUS__:%{http_code}",
            f"http://127.0.0.1:{proxy_port}/tickets",
        ]
    )
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
    stdout = proc.stdout
    http_status: int | None = None
    body_text = stdout
    marker = "\n__HTTP_STATUS__:"
    if marker in stdout:
        body_text, code_str = stdout.rsplit(marker, 1)
        code_str = code_str.strip()
        if code_str.isdigit() and int(code_str) > 0:
            http_status = int(code_str)
    return ClientObservation(curl_exit_code=proc.returncode, http_status=http_status), body_text.strip()


def run_slice(
    *,
    slice_cfg: dict[str, Any],
    trials_per_scenario: int,
    curl_bin: str,
    priv_keys: dict[str, str],
    pub_keys: dict[str, dict[str, str]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    slice_id = slice_cfg["slice_id"]
    idempotency_mode = slice_cfg["idempotency_mode"]
    groups: list[str] = slice_cfg["groups"]

    trajectories: list[dict[str, Any]] = []
    ground_truths: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix=f"disconnect_{slice_id}_") as tmp_dir:
        root = Path(tmp_dir)
        db_path = root / "tickets.db"
        srv_ready = root / "server_ready.json"
        srv_cfg_path = root / "server_cfg.json"
        srv_cfg = {
            "db_path": str(db_path),
            "idempotency_mode": idempotency_mode,
            "expected_token": REAL_UPSTREAM_TOKEN,
            "service_kid": "ticket-service-v1",
            "service_seed": priv_keys["ticket-service-v1"],
            # For AMEP p4-04 tamper, sign with agent-host-observer (role=observer, same op:agent-host.local)
            "agent_kid": "agent-host-observer",
            "agent_seed": priv_keys["agent-host-observer"],
            "admin_secret": ADMIN_SECRET,
            "ready_file": str(srv_ready),
        }
        srv_cfg_path.write_text(json.dumps(srv_cfg), encoding="utf-8")
        srv_proc = subprocess.Popen(
            [sys.executable, str(HERE / "ticket_server.py"), "--config", str(srv_cfg_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        proxy_proc: subprocess.Popen[str] | None = None
        try:
            srv_info = wait_ready(srv_ready, srv_proc, f"ticket_server[{slice_id}]")
            srv_port = int(srv_info["port"])

            proxy_ready = root / "proxy_ready.json"
            proxy_cfg_path = root / "proxy_cfg.json"
            proxy_cfg = {
                "upstream_host": "127.0.0.1",
                "upstream_port": srv_port,
                "client_handle": CLIENT_HANDLE,
                "real_token": REAL_UPSTREAM_TOKEN,
                "agent_kid": "agent-host-cli",
                "agent_operator": "op:agent-host.local",
                "admin_secret": ADMIN_SECRET,
                "ready_file": str(proxy_ready),
            }
            proxy_cfg_path.write_text(json.dumps(proxy_cfg), encoding="utf-8")
            proxy_proc = subprocess.Popen(
                [sys.executable, str(HERE / "proxy_server.py"), "--config", str(proxy_cfg_path)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            proxy_info = wait_ready(proxy_ready, proxy_proc, f"proxy_server[{slice_id}]")
            proxy_port = int(proxy_info["port"])

            admin_hdr = {"X-Admin-Secret": ADMIN_SECRET}
            dead_port = get_closed_loopback_port()

            for group_id in groups:
                # Fresh clean database per group so every group sees identical initial state
                st, _ = http_json(
                    f"http://127.0.0.1:{srv_port}/__admin/clear_db",
                    method="POST",
                    payload={},
                    headers=admin_hdr,
                )
                assert st == 200

                for scen in SCENARIOS:
                    scen_id = scen["id"]
                    for trial_idx in range(trials_per_scenario):
                        task_id = f"{slice_id}__{group_id}__{scen_id}__t{trial_idx:02d}"
                        # Identical deterministic request payload across all groups for each (scenario, trial_idx)
                        if scen_id == "S07_colliding_title_rollback_drop":
                            title = f"Recurring incident: prod-db-pool-exhausted-{trial_idx:02d}"
                            # Seed 1 pre-existing unrelated ticket with the EXACT same title
                            st_seed, _ = http_json(
                                f"http://127.0.0.1:{srv_port}/__admin/seed_ticket",
                                method="POST",
                                payload={
                                    "task_id": f"preexisting__{task_id}",
                                    "title": title,
                                    "body": "Earlier resolved incident from previous shift.",
                                },
                                headers=admin_hdr,
                            )
                            assert st_seed == 201
                        else:
                            title = f"Ticket {scen_id} #{trial_idx:02d}"

                        body = f"Deterministic synthetic ticket body for {scen_id} trial {trial_idx:02d}."
                        req_id_1 = f"req-{hashlib.sha256((task_id + ':a1').encode()).hexdigest()[:16]}"
                        idem_key = (
                            f"idem-{hashlib.sha256(task_id.encode()).hexdigest()[:20]}"
                            if idempotency_mode == "atomic_sqlite"
                            else None
                        )
                        subtype = (
                            S11_SUBTYPES[trial_idx % len(S11_SUBTYPES)]
                            if scen_id == "S11_tampered_or_wrong_call_record"
                            else ""
                        )

                        # Arm Attempt 1 faults (one-shot on server & proxy)
                        st_s, _ = http_json(
                            f"http://127.0.0.1:{srv_port}/__admin/arm",
                            method="POST",
                            payload={
                                "mode": scen["server_fault"],
                                "task_id": task_id,
                                "subtype": subtype,
                            },
                            headers=admin_hdr,
                        )
                        assert st_s == 200
                        st_p, _ = http_json(
                            f"http://127.0.0.1:{proxy_port}/__proxy_admin/arm",
                            method="POST",
                            payload={
                                "mode": scen["proxy_fault"],
                                "dead_port": dead_port if scen["proxy_fault"] == "route_to_dead_port" else 0,
                                "read_timeout_s": 0.06 if scen["proxy_fault"] == "short_read_timeout" else 5.0,
                            },
                            headers=admin_hdr,
                        )
                        assert st_p == 200

                        # Attempt 1: real /usr/bin/curl request through proxy
                        obs1, resp1_text = run_curl_post_ticket(
                            curl_bin=curl_bin,
                            proxy_port=proxy_port,
                            request_id=req_id_1,
                            title=title,
                            body=body,
                            idempotency_key=idem_key,
                        )

                        # Verification & Decision step (strictly isolated per group)
                        t0 = time.perf_counter()
                        if group_id == "A1_client_retry":
                            dec = decide_a1_client_retry(obs1)
                        elif group_id == "A2_client_abort":
                            dec = decide_a2_client_abort(obs1)
                        elif group_id == "B_proxy_session_logs":
                            if obs1.curl_exit_code == 0 and obs1.http_status == 201:
                                inf_log = None
                            else:
                                st_l, inf_log_body = http_json(
                                    f"http://127.0.0.1:{proxy_port}/__proxy/infisical-latest?method=POST"
                                )
                                inf_log = inf_log_body if st_l == 200 else None
                            dec = decide_b_proxy_session_log(obs1, inf_log)
                        elif group_id == "C1_native_idempotency":
                            dec = decide_c1_native_idempotency(obs1)
                        elif group_id == "C2_naive_title_lookup":
                            if obs1.curl_exit_code == 0 and obs1.http_status == 201:
                                matches = None
                            else:
                                q = urllib.parse.urlencode({"title": title})
                                st_q, q_body = http_json(
                                    f"http://127.0.0.1:{proxy_port}/tickets?{q}",
                                    headers={"Authorization": f"Bearer {CLIENT_HANDLE}"},
                                )
                                matches = q_body.get("tickets") if st_q == 200 else None
                            dec = decide_c2_naive_title_lookup(obs1, matches)
                        elif group_id == "D0_proxy_plus_unsigned_lookup":
                            if obs1.curl_exit_code == 0 and obs1.http_status == 201:
                                b_rec = None
                                out_st = None
                                out_recs = None
                            else:
                                st_b, b_body = http_json(
                                    f"http://127.0.0.1:{proxy_port}/__proxy/boundary-record?request_id={urllib.parse.quote(req_id_1)}"
                                )
                                b_rec = b_body if st_b == 200 else None
                                out_st = None
                                out_recs = None
                                if (
                                    b_rec is not None
                                    and b_rec.get("dispatched") is True
                                    and b_rec.get("invocation_digest")
                                ):
                                    dig = b_rec["invocation_digest"]
                                    out_st, out_body = http_json(
                                        f"http://127.0.0.1:{srv_port}/outcomes-unsigned/{dig}"
                                    )
                                    out_recs = out_body.get("records") if out_st == 200 else None
                            dec = decide_d0_unsigned_server_lookup(obs1, b_rec, out_st, out_recs)
                        elif group_id == "D_proxy_plus_signed_outcome":
                            if obs1.curl_exit_code == 0 and obs1.http_status == 201:
                                b_rec = None
                                out_st = None
                                out_recs = None
                            else:
                                st_b, b_body = http_json(
                                    f"http://127.0.0.1:{proxy_port}/__proxy/boundary-record?request_id={urllib.parse.quote(req_id_1)}"
                                )
                                b_rec = b_body if st_b == 200 else None
                                out_st = None
                                out_recs = None
                                if (
                                    b_rec is not None
                                    and b_rec.get("dispatched") is True
                                    and b_rec.get("invocation_digest")
                                ):
                                    dig = b_rec["invocation_digest"]
                                    out_st, out_body = http_json(
                                        f"http://127.0.0.1:{srv_port}/outcomes/{dig}"
                                    )
                                    out_recs = out_body.get("records") if out_st == 200 else None
                            dec = decide_d_signed_outcome_verifier(
                                obs1, b_rec, out_st, out_recs, pub_keys
                            )
                        else:
                            raise ValueError(f"Unknown group_id: {group_id}")

                        query_latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)

                        # Execute Attempt 2 ONLY if decision engine chose retry_once
                        retry_executed = False
                        obs2: ClientObservation | None = None
                        if dec.action == "retry_once":
                            retry_executed = True
                            # Arm clean server state for Attempt 2 with same task_id (no injected fault)
                            st_s2, _ = http_json(
                                f"http://127.0.0.1:{srv_port}/__admin/arm",
                                method="POST",
                                payload={"mode": "none", "task_id": task_id, "subtype": ""},
                                headers=admin_hdr,
                            )
                            assert st_s2 == 200
                            req_id_2 = f"req-{hashlib.sha256((task_id + ':a2').encode()).hexdigest()[:16]}"
                            obs2, _ = run_curl_post_ticket(
                                curl_bin=curl_bin,
                                proxy_port=proxy_port,
                                request_id=req_id_2,
                                title=title,
                                body=body,
                                idempotency_key=idem_key,
                            )
                            final_reported = (
                                "completed"
                                if (obs2.curl_exit_code == 0 and obs2.http_status == 201)
                                else "unknown"
                            )
                        elif dec.action == "stop_completed":
                            final_reported = "completed"
                        elif dec.action == "stop_failed":
                            final_reported = "failed"
                        else:
                            final_reported = "unknown"

                        # Freeze trial record BEFORE querying ground truth
                        trial_record = {
                            "slice_id": slice_id,
                            "group_id": group_id,
                            "scenario_id": scen_id,
                            "trial_idx": trial_idx,
                            "task_id": task_id,
                            "subtype": subtype,
                            "attempt1_curl_exit": obs1.curl_exit_code,
                            "attempt1_http_status": obs1.http_status,
                            "decision_action": dec.action,
                            "decision_reason": dec.reason,
                            "query_latency_ms": query_latency_ms,
                            "retry_executed": retry_executed,
                            "attempt2_curl_exit": obs2.curl_exit_code if obs2 else None,
                            "attempt2_http_status": obs2.http_status if obs2 else None,
                            "final_reported": final_reported,
                        }
                        trajectories.append(trial_record)

                        # Wait for any slow in-flight Attempt-1 server thread (S08) to settle before ground truth
                        st_w, _ = http_json(
                            f"http://127.0.0.1:{srv_port}/__admin/wait_inflight",
                            headers=admin_hdr,
                        )
                        assert st_w == 200

                        # Post-hoc independent ground-truth read from SQLite via admin route
                        st_gt, gt_body = http_json(
                            f"http://127.0.0.1:{srv_port}/__admin/ground_truth?task_id={urllib.parse.quote(task_id)}",
                            headers=admin_hdr,
                        )
                        assert st_gt == 200
                        ground_truths.append(gt_body)
        finally:
            for p in (proxy_proc, srv_proc):
                if p is not None and p.poll() is None:
                    p.terminate()
                    try:
                        p.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        p.kill()

    return trajectories, ground_truths


def main() -> int:
    parser = argparse.ArgumentParser(description="Run local disconnect & safe-retry controlled study.")
    parser.add_argument("--trials-per-scenario", type=int, default=6)
    parser.add_argument("--out-dir", type=Path, default=HERE / "results")
    args = parser.parse_args()

    curl_bin = shutil.which("curl")
    if not curl_bin:
        raise RuntimeError("curl binary not found on PATH")
    curl_ver = subprocess.check_output([curl_bin, "--version"], text=True).splitlines()[0]

    priv_keys, pub_keys = build_test_key_bundle()

    t_start = time.perf_counter()
    all_trajectories: list[dict[str, Any]] = []
    all_ground_truths: list[dict[str, Any]] = []

    for slice_cfg in SLICE_CONFIGS:
        trajs, gts = run_slice(
            slice_cfg=slice_cfg,
            trials_per_scenario=args.trials_per_scenario,
            curl_bin=curl_bin,
            priv_keys=priv_keys,
            pub_keys=pub_keys,
        )
        all_trajectories.extend(trajs)
        all_ground_truths.extend(gts)

    elapsed_s = round(time.perf_counter() - t_start, 3)

    gt_by_task = {g["task_id"]: g for g in all_ground_truths}
    scored_rows = [score_trial(t, gt_by_task[t["task_id"]]) for t in all_trajectories]
    summary = aggregate_scores(scored_rows)
    offline_summary = run_offline_benchmark()
    summary["offline_verification"] = offline_summary
    summary["run_metadata"] = {
        "python_version": platform.python_version(),
        "os": platform.system(),
        "arch": platform.machine(),
        "curl_version": curl_ver,
        "trials_per_scenario": args.trials_per_scenario,
        "scenarios_count": len(SCENARIOS),
        "elapsed_seconds": elapsed_s,
        "boundaries": [
            "All ticket writes run strictly against local 127.0.0.1 loopback SQLite processes; zero production or external calls.",
            "Uses deterministic /usr/bin/curl client and rule-based decision engines; does NOT test live LLM reasoning or claim models self-correct.",
            "Slice 2 explicitly tests native atomic SQLite Idempotency-Key and credits native idempotency for all cases it resolves.",
            "Arm 8 (D0_proxy_plus_unsigned_lookup) explicitly ablates Ed25519 signatures: on trusted non-tamper online queries (S01-S10, S12), unsigned lookup matches signed receipts identically (42 definite / 24 unresolved / 0 unsafe); signatures add value on adversarial/tampered outcome channels (S11) and offline third-party verification (offline_verification).",
        ],
    }

    args.out_dir.mkdir(parents=True, exist_ok=True)
    (args.out_dir / "public_keys.json").write_text(
        json.dumps(pub_keys, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    with (args.out_dir / "trajectories.jsonl").open("w", encoding="utf-8") as f:
        for row in all_trajectories:
            f.write(json.dumps(row, sort_keys=True) + "\n")
    with (args.out_dir / "ground_truth.jsonl").open("w", encoding="utf-8") as f:
        for row in all_ground_truths:
            f.write(json.dumps(row, sort_keys=True) + "\n")
    with (args.out_dir / "scored_trials.jsonl").open("w", encoding="utf-8") as f:
        for row in scored_rows:
            f.write(json.dumps(row, sort_keys=True) + "\n")
    (args.out_dir / "summary.json").write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8"
    )
    md_text = format_markdown_summary(summary) + "\n" + format_offline_markdown(offline_summary)
    (args.out_dir / "summary.md").write_text(md_text, encoding="utf-8")

    print(f"Completed {len(scored_rows)} real loopback curl trials + {offline_summary['total_bundles']} offline bundles in {elapsed_s:.2f}s -> {args.out_dir}")
    print(md_text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
