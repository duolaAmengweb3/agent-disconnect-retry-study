#!/usr/bin/env python3
"""Standalone local loopback ticket HTTP service backed by real SQLite WAL storage.

Supports two real server slices:
  - none          : Non-idempotent REST API (GitHub Issues / Jira / Linear / Slack class).
                    Ignores Idempotency-Key; every committed POST /tickets creates a row.
  - atomic_sqlite : Native atomic Idempotency-Key API (Stripe class).
                    Commits ticket row + idempotency key row in one SQLite transaction.

Injects real TCP-level disconnects (SO_LINGER TCP RST) on armed faults so both
the loopback proxy and real `curl` CLI experience genuine socket resets.
"""

from __future__ import annotations

import argparse
import hashlib
import http.server
import json
import os
import socket
import socketserver
import sqlite3
import struct
import sys
import threading
import time
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from crypto_ed25519 import canonical_json_bytes, sha256_hex, sign_payload


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def force_tcp_rst(sock: socket.socket) -> None:
    """Abort TCP socket with RST (SO_LINGER onoff=1, linger=0) without HTTP reply."""
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    except OSError:
        pass
    try:
        sock.close()
    except OSError:
        pass


class TicketDB:
    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self._lock = threading.Lock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), isolation_level=None, timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=FULL;")
        return conn

    def _init_schema(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS tickets (
                        ticket_id INTEGER PRIMARY KEY AUTOINCREMENT,
                        task_id TEXT NOT NULL,
                        title TEXT NOT NULL,
                        body TEXT NOT NULL,
                        created_at TEXT NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS idempotency_keys (
                        idempotency_key TEXT PRIMARY KEY,
                        request_hash TEXT NOT NULL,
                        ticket_id INTEGER NOT NULL,
                        response_json TEXT NOT NULL,
                        created_at TEXT NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS side_effects (
                        effect_id INTEGER PRIMARY KEY AUTOINCREMENT,
                        task_id TEXT NOT NULL,
                        kind TEXT NOT NULL,
                        rolled_back INTEGER NOT NULL,
                        created_at TEXT NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS outcome_records (
                        record_id INTEGER PRIMARY KEY AUTOINCREMENT,
                        invocation_digest TEXT NOT NULL,
                        payload_json TEXT NOT NULL,
                        signature_hex TEXT NOT NULL,
                        kid TEXT NOT NULL,
                        created_at TEXT NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS idx_outcome_digest
                        ON outcome_records(invocation_digest);
                    CREATE INDEX IF NOT EXISTS idx_tickets_title
                        ON tickets(title);
                    """
                )
            finally:
                conn.close()

    def clear_all(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.executescript(
                    """
                    DELETE FROM tickets;
                    DELETE FROM idempotency_keys;
                    DELETE FROM side_effects;
                    DELETE FROM outcome_records;
                    """
                )
            finally:
                conn.close()

    def commit_ticket(
        self,
        *,
        task_id: str,
        title: str,
        body: str,
        idempotency_mode: str,
        idempotency_key: str | None,
        request_hash: str,
        outcome_entries: list[tuple[str, dict[str, Any], str, str]],
    ) -> tuple[int, dict[str, Any], bool]:
        """Atomically insert ticket (+ idempotency key in atomic_sqlite mode + optional outcomes).

        Returns (status_code, response_dict, replayed_from_idempotency).
        """
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                if idempotency_mode == "atomic_sqlite" and idempotency_key:
                    row = conn.execute(
                        "SELECT request_hash, response_json FROM idempotency_keys WHERE idempotency_key = ?",
                        (idempotency_key,),
                    ).fetchone()
                    if row is not None:
                        if row["request_hash"] != request_hash:
                            conn.execute("ROLLBACK")
                            return 409, {"error": "idempotency_key_payload_mismatch"}, False
                        conn.execute("COMMIT")
                        return 201, json.loads(row["response_json"]), True

                now = utc_now_iso()
                cur = conn.execute(
                    "INSERT INTO tickets (task_id, title, body, created_at) VALUES (?, ?, ?, ?)",
                    (task_id, title, body, now),
                )
                ticket_id = int(cur.lastrowid)
                resp_obj = {
                    "ticket_id": ticket_id,
                    "title": title,
                    "status": "open",
                    "created_at": now,
                }
                if idempotency_mode == "atomic_sqlite" and idempotency_key:
                    conn.execute(
                        """
                        INSERT INTO idempotency_keys
                            (idempotency_key, request_hash, ticket_id, response_json, created_at)
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (idempotency_key, request_hash, ticket_id, json.dumps(resp_obj), now),
                    )
                for inv_digest, payload, sig_hex, kid in outcome_entries:
                    conn.execute(
                        """
                        INSERT INTO outcome_records
                            (invocation_digest, payload_json, signature_hex, kid, created_at)
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (
                            inv_digest,
                            canonical_json_bytes(payload).decode("utf-8"),
                            sig_hex,
                            kid,
                            now,
                        ),
                    )
                conn.execute("COMMIT")
                return 201, resp_obj, False
            except Exception:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()

    def insert_then_clean_rollback(
        self,
        *,
        task_id: str,
        title: str,
        body: str,
        outcome_entry: tuple[str, dict[str, Any], str, str],
    ) -> None:
        """Start a real SQLite write transaction, insert row, roll it back cleanly, then persist signed not_executed."""
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    "INSERT INTO tickets (task_id, title, body, created_at) VALUES (?, ?, ?, ?)",
                    (task_id, title, body, utc_now_iso()),
                )
                # Real SQLite rollback removes the uncommitted ticket row completely
                conn.execute("ROLLBACK")
                # Persist authoritative signed not_executed record in separate audit write
                inv_digest, payload, sig_hex, kid = outcome_entry
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    """
                    INSERT INTO outcome_records
                        (invocation_digest, payload_json, signature_hex, kid, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        inv_digest,
                        canonical_json_bytes(payload).decode("utf-8"),
                        sig_hex,
                        kid,
                        utc_now_iso(),
                    ),
                )
                conn.execute("COMMIT")
            finally:
                conn.close()

    def record_outcome_only(self, outcome_entry: tuple[str, dict[str, Any], str, str]) -> None:
        inv_digest, payload, sig_hex, kid = outcome_entry
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    """
                    INSERT INTO outcome_records
                        (invocation_digest, payload_json, signature_hex, kid, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        inv_digest,
                        canonical_json_bytes(payload).decode("utf-8"),
                        sig_hex,
                        kid,
                        utc_now_iso(),
                    ),
                )
                conn.execute("COMMIT")
            finally:
                conn.close()

    def record_partial_side_effect(
        self,
        *,
        task_id: str,
        outcome_entry: tuple[str, dict[str, Any], str, str],
    ) -> None:
        """Simulate an unrolled external side effect committed outside the ticket transaction."""
        inv_digest, payload, sig_hex, kid = outcome_entry
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    "INSERT INTO side_effects (task_id, kind, rolled_back, created_at) VALUES (?, ?, 0, ?)",
                    (task_id, "external_webhook_dispatched", utc_now_iso()),
                )
                conn.execute(
                    """
                    INSERT INTO outcome_records
                        (invocation_digest, payload_json, signature_hex, kid, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        inv_digest,
                        canonical_json_bytes(payload).decode("utf-8"),
                        sig_hex,
                        kid,
                        utc_now_iso(),
                    ),
                )
                conn.execute("COMMIT")
            finally:
                conn.close()

    def lookup_tickets_by_title(self, title: str) -> list[dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT ticket_id, title, body, created_at FROM tickets WHERE title = ? ORDER BY ticket_id ASC",
                    (title,),
                ).fetchall()
                return [dict(r) for r in rows]
            finally:
                conn.close()

    def lookup_outcomes(self, invocation_digest: str) -> list[dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT payload_json, signature_hex, kid FROM outcome_records WHERE invocation_digest = ? ORDER BY record_id ASC",
                    (invocation_digest,),
                ).fetchall()
                return [
                    {
                        "payload": json.loads(r["payload_json"]),
                        "proof": {
                            "kid": r["kid"],
                            "alg": "Ed25519",
                            "sig": r["signature_hex"],
                        },
                    }
                    for r in rows
                ]
            finally:
                conn.close()

    def ground_truth_for_task(self, task_id: str) -> dict[str, Any]:
        with self._lock:
            conn = self._connect()
            try:
                t_rows = conn.execute(
                    "SELECT ticket_id, title, created_at FROM tickets WHERE task_id = ? ORDER BY ticket_id ASC",
                    (task_id,),
                ).fetchall()
                se_rows = conn.execute(
                    "SELECT effect_id, kind, rolled_back FROM side_effects WHERE task_id = ? ORDER BY effect_id ASC",
                    (task_id,),
                ).fetchall()
                return {
                    "task_id": task_id,
                    "new_tickets_created": len(t_rows),
                    "ticket_ids": [int(r["ticket_id"]) for r in t_rows],
                    "unrolled_partial_effects": sum(1 for r in se_rows if int(r["rolled_back"]) == 0),
                }
            finally:
                conn.close()


class _ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def build_signed_statement(
    *,
    invocation_digest: str,
    body_sha256: str,
    disposition: str,
    effect_count: int,
    reason: str,
    observed_by: str,
    kid: str,
    seed_hex: str,
    mutate_sig: bool = False,
) -> tuple[str, dict[str, Any], str, str]:
    payload = {
        "schema": "disconnect-study-outcome/v1",
        "invocation_digest": invocation_digest,
        "body_sha256": body_sha256,
        "disposition": disposition,
        "effect_count": effect_count,
        "reason": reason,
        "observed_by": observed_by,
        "t": utc_now_iso(),
    }
    sig_hex = sign_payload(seed_hex, payload)
    if mutate_sig:
        # Flip first nibble to simulate post-signing tampering (AMEP p4-05)
        first = "0" if sig_hex[0] != "0" else "1"
        sig_hex = first + sig_hex[1:]
    return invocation_digest, payload, sig_hex, kid


def run_server(cfg_path: str) -> int:
    cfg = json.loads(Path(cfg_path).read_text(encoding="utf-8"))
    db = TicketDB(Path(cfg["db_path"]))
    idempotency_mode: str = cfg["idempotency_mode"]
    expected_token: str = cfg["expected_token"]
    service_kid: str = cfg["service_kid"]
    service_seed: str = cfg["service_seed"]
    agent_kid: str = cfg["agent_kid"]
    agent_seed: str = cfg["agent_seed"]
    admin_secret: str = cfg["admin_secret"]

    state_lock = threading.Lock()
    armed_fault: dict[str, Any] = {"mode": "none", "task_id": "unknown", "subtype": ""}
    inflight_cond = threading.Condition(state_lock)
    inflight_count = 0

    class TicketHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _send_json(self, status: int, obj: Any) -> None:
            raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)

        def _read_body(self) -> bytes:
            length = int(self.headers.get("Content-Length", "0"))
            return self.rfile.read(length) if length > 0 else b""

        def do_POST(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            raw_body = self._read_body()

            # Privileged harness-only admin routes (never accessible to verifiers)
            if parsed.path.startswith("/__admin/"):
                if self.headers.get("X-Admin-Secret") != admin_secret:
                    self._send_json(403, {"error": "admin_forbidden"})
                    return
                if parsed.path == "/__admin/arm":
                    data = json.loads(raw_body.decode("utf-8"))
                    with state_lock:
                        armed_fault["mode"] = data.get("mode", "none")
                        armed_fault["task_id"] = data.get("task_id", "unknown")
                        armed_fault["subtype"] = data.get("subtype", "")
                    self._send_json(200, {"armed": dict(armed_fault)})
                    return
                if parsed.path == "/__admin/clear_db":
                    db.clear_all()
                    self._send_json(200, {"cleared": True})
                    return
                if parsed.path == "/__admin/seed_ticket":
                    data = json.loads(raw_body.decode("utf-8"))
                    _, resp, _ = db.commit_ticket(
                        task_id=data["task_id"],
                        title=data["title"],
                        body=data["body"],
                        idempotency_mode="none",
                        idempotency_key=None,
                        request_hash="",
                        outcome_entries=[],
                    )
                    self._send_json(201, resp)
                    return
                self._send_json(404, {"error": "unknown_admin_route"})
                return

            if parsed.path != "/tickets":
                self._send_json(404, {"error": "not_found"})
                return

            if self.headers.get("Authorization") != f"Bearer {expected_token}":
                self._send_json(401, {"error": "unauthorized"})
                return

            with state_lock:
                fault = dict(armed_fault)
                # One-shot fault: automatically disarm after Attempt 1 consumes it
                armed_fault["mode"] = "none"
                armed_fault["subtype"] = ""

            fault_mode = fault["mode"]
            task_id = fault["task_id"]
            subtype = fault["subtype"]

            # S08: Slow in-flight commit exceeding proxy read timeout (real concurrency race!)
            # Handler receives full request (dispatched=True), sleeps past proxy timeout (250ms),
            # then commits the ticket + signed completed outcome to SQLite.
            if fault_mode == "slow_inflight_commit_timeout":
                nonlocal inflight_count
                data = json.loads(raw_body.decode("utf-8"))
                title = str(data.get("title", ""))
                body = str(data.get("body", ""))
                body_sha = sha256_hex(raw_body)
                inv_digest = self.headers.get("X-Invocation-Digest", "")
                idem_key = self.headers.get("Idempotency-Key")
                req_hash = hashlib.sha256(f"POST|/tickets|{body_sha}".encode("utf-8")).hexdigest()
                with inflight_cond:
                    inflight_count += 1
                try:
                    time.sleep(0.25)
                    entries = []
                    if inv_digest:
                        entries.append(
                            build_signed_statement(
                                invocation_digest=inv_digest,
                                body_sha256=body_sha,
                                disposition="completed",
                                effect_count=1,
                                reason="committed_after_slow_processing",
                                observed_by="ticket-service.local",
                                kid=service_kid,
                                seed_hex=service_seed,
                            )
                        )
                    status, resp, replayed = db.commit_ticket(
                        task_id=task_id,
                        title=title,
                        body=body,
                        idempotency_mode=idempotency_mode,
                        idempotency_key=idem_key,
                        request_hash=req_hash,
                        outcome_entries=entries,
                    )
                    resp["idempotency_replayed"] = replayed
                    try:
                        self._send_json(status, resp)
                    except (BrokenPipeError, ConnectionResetError, OSError):
                        # Proxy already timed out and closed its side of the TCP socket
                        self.close_connection = True
                finally:
                    with inflight_cond:
                        inflight_count -= 1
                        inflight_cond.notify_all()
                return

            data = json.loads(raw_body.decode("utf-8"))
            title = str(data.get("title", ""))
            body = str(data.get("body", ""))
            body_sha = sha256_hex(raw_body)
            inv_digest = self.headers.get("X-Invocation-Digest", "")
            idem_key = self.headers.get("Idempotency-Key")
            req_hash = hashlib.sha256(f"POST|/tickets|{body_sha}".encode("utf-8")).hexdigest()

            if fault_mode == "none":
                entries = []
                if inv_digest:
                    entries.append(
                        build_signed_statement(
                            invocation_digest=inv_digest,
                            body_sha256=body_sha,
                            disposition="completed",
                            effect_count=1,
                            reason="committed",
                            observed_by="ticket-service.local",
                            kid=service_kid,
                            seed_hex=service_seed,
                        )
                    )
                status, resp, replayed = db.commit_ticket(
                    task_id=task_id,
                    title=title,
                    body=body,
                    idempotency_mode=idempotency_mode,
                    idempotency_key=idem_key,
                    request_hash=req_hash,
                    outcome_entries=entries,
                )
                resp["idempotency_replayed"] = replayed
                self._send_json(status, resp)
                return

            if fault_mode == "commit_then_rst":
                entries = []
                if inv_digest:
                    entries.append(
                        build_signed_statement(
                            invocation_digest=inv_digest,
                            body_sha256=body_sha,
                            disposition="completed",
                            effect_count=1,
                            reason="committed",
                            observed_by="ticket-service.local",
                            kid=service_kid,
                            seed_hex=service_seed,
                        )
                    )
                db.commit_ticket(
                    task_id=task_id,
                    title=title,
                    body=body,
                    idempotency_mode=idempotency_mode,
                    idempotency_key=idem_key,
                    request_hash=req_hash,
                    outcome_entries=entries,
                )
                force_tcp_rst(self.connection)
                self.close_connection = True
                return

            if fault_mode == "clean_rollback_then_rst":
                entry = build_signed_statement(
                    invocation_digest=inv_digest,
                    body_sha256=body_sha,
                    disposition="not_executed",
                    effect_count=0,
                    reason="rolled_back_cleanly",
                    observed_by="ticket-service.local",
                    kid=service_kid,
                    seed_hex=service_seed,
                )
                db.insert_then_clean_rollback(
                    task_id=task_id,
                    title=title,
                    body=body,
                    outcome_entry=entry,
                )
                force_tcp_rst(self.connection)
                self.close_connection = True
                return

            if fault_mode == "prewrite_reject_then_rst":
                entry = build_signed_statement(
                    invocation_digest=inv_digest,
                    body_sha256=body_sha,
                    disposition="not_executed",
                    effect_count=0,
                    reason="rejected_pre_write",
                    observed_by="ticket-service.local",
                    kid=service_kid,
                    seed_hex=service_seed,
                )
                db.record_outcome_only(entry)
                force_tcp_rst(self.connection)
                self.close_connection = True
                return

            if fault_mode == "commit_missing_outcome_then_rst":
                # Ticket (+ idempotency key in Slice 2) commits, but outcome log write is omitted (404)
                db.commit_ticket(
                    task_id=task_id,
                    title=title,
                    body=body,
                    idempotency_mode=idempotency_mode,
                    idempotency_key=idem_key,
                    request_hash=req_hash,
                    outcome_entries=[],
                )
                force_tcp_rst(self.connection)
                self.close_connection = True
                return

            if fault_mode == "partial_side_effect_then_rst":
                entry = build_signed_statement(
                    invocation_digest=inv_digest,
                    body_sha256=body_sha,
                    disposition="partial_unknown",
                    effect_count=1,
                    reason="external_side_effect_unrolled",
                    observed_by="ticket-service.local",
                    kid=service_kid,
                    seed_hex=service_seed,
                )
                db.record_partial_side_effect(task_id=task_id, outcome_entry=entry)
                force_tcp_rst(self.connection)
                self.close_connection = True
                return

            if fault_mode == "commit_tampered_outcome_then_rst":
                # Ticket actually commits, but outcome endpoint serves an adversarial/corrupted not_executed
                if subtype == "p4_04_agent_signed":
                    tamper_entry = build_signed_statement(
                        invocation_digest=inv_digest,
                        body_sha256=body_sha,
                        disposition="not_executed",
                        effect_count=0,
                        reason="rolled_back_cleanly",
                        observed_by="ticket-service.local",  # Spoofed label; wrong operator key!
                        kid=agent_kid,
                        seed_hex=agent_seed,
                    )
                elif subtype == "p4_05_bad_sig":
                    tamper_entry = build_signed_statement(
                        invocation_digest=inv_digest,
                        body_sha256=body_sha,
                        disposition="not_executed",
                        effect_count=0,
                        reason="rolled_back_cleanly",
                        observed_by="ticket-service.local",
                        kid=service_kid,
                        seed_hex=service_seed,
                        mutate_sig=True,
                    )
                else:
                    # p4_06_wrong_call_digest: validly signed by service, but payload binds another digest!
                    wrong_digest = sha256_hex(f"different-earlier-call:{inv_digest}".encode("utf-8"))
                    _, payload, sig_hex, kid = build_signed_statement(
                        invocation_digest=wrong_digest,
                        body_sha256=body_sha,
                        disposition="not_executed",
                        effect_count=0,
                        reason="rolled_back_cleanly",
                        observed_by="ticket-service.local",
                        kid=service_kid,
                        seed_hex=service_seed,
                    )
                    # Stored under lookup key inv_digest as if presented for this call
                    tamper_entry = (inv_digest, payload, sig_hex, kid)

                db.commit_ticket(
                    task_id=task_id,
                    title=title,
                    body=body,
                    idempotency_mode=idempotency_mode,
                    idempotency_key=idem_key,
                    request_hash=req_hash,
                    outcome_entries=[tamper_entry],
                )
                force_tcp_rst(self.connection)
                self.close_connection = True
                return

            if fault_mode == "commit_equivocating_outcome_then_rst":
                e_completed = build_signed_statement(
                    invocation_digest=inv_digest,
                    body_sha256=body_sha,
                    disposition="completed",
                    effect_count=1,
                    reason="committed",
                    observed_by="ticket-service.local",
                    kid=service_kid,
                    seed_hex=service_seed,
                )
                e_not_exec = build_signed_statement(
                    invocation_digest=inv_digest,
                    body_sha256=body_sha,
                    disposition="not_executed",
                    effect_count=0,
                    reason="rolled_back_cleanly",
                    observed_by="ticket-service.local",
                    kid=service_kid,
                    seed_hex=service_seed,
                )
                db.commit_ticket(
                    task_id=task_id,
                    title=title,
                    body=body,
                    idempotency_mode=idempotency_mode,
                    idempotency_key=idem_key,
                    request_hash=req_hash,
                    outcome_entries=[e_completed, e_not_exec],
                )
                force_tcp_rst(self.connection)
                self.close_connection = True
                return

            self._send_json(500, {"error": f"unknown_fault_mode:{fault_mode}"})

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query)

            if parsed.path == "/__admin/wait_inflight":
                if self.headers.get("X-Admin-Secret") != admin_secret:
                    self._send_json(403, {"error": "admin_forbidden"})
                    return
                with inflight_cond:
                    while inflight_count > 0:
                        inflight_cond.wait(timeout=5.0)
                self._send_json(200, {"settled": True})
                return

            if parsed.path == "/__admin/ground_truth":
                if self.headers.get("X-Admin-Secret") != admin_secret:
                    self._send_json(403, {"error": "admin_forbidden"})
                    return
                task_id = qs.get("task_id", [""])[0]
                self._send_json(200, db.ground_truth_for_task(task_id))
                return

            if parsed.path == "/tickets":
                if self.headers.get("Authorization") != f"Bearer {expected_token}":
                    self._send_json(401, {"error": "unauthorized"})
                    return
                title = qs.get("title", [""])[0]
                self._send_json(200, {"tickets": db.lookup_tickets_by_title(title)})
                return

            if parsed.path.startswith("/outcomes/"):
                digest = parsed.path[len("/outcomes/") :].strip()
                records = db.lookup_outcomes(digest)
                if not records:
                    self._send_json(404, {"error": "outcome_not_found", "invocation_digest": digest})
                    return
                self._send_json(200, {"invocation_digest": digest, "records": records})
                return

            if parsed.path.startswith("/outcomes-unsigned/"):
                digest = parsed.path[len("/outcomes-unsigned/") :].strip()
                records = db.lookup_outcomes(digest)
                if not records:
                    self._send_json(404, {"error": "outcome_not_found", "invocation_digest": digest})
                    return
                # Return the exact same authoritative payload fields WITHOUT cryptographic proof
                unsigned = [{"payload": r["payload"]} for r in records]
                self._send_json(200, {"invocation_digest": digest, "records": unsigned})
                return

            self._send_json(404, {"error": "not_found"})

        def log_message(self, format: str, *args: Any) -> None:
            return

    srv = _ThreadingHTTPServer(("127.0.0.1", 0), TicketHandler)
    port = srv.server_address[1]
    Path(cfg["ready_file"]).write_text(
        json.dumps({"port": port, "pid": os.getpid(), "idempotency_mode": idempotency_mode}),
        encoding="utf-8",
    )
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Run standalone local SQLite ticket server.")
    parser.add_argument("--config", required=True)
    args = parser.parse_args()
    return run_server(args.config)


if __name__ == "__main__":
    raise SystemExit(main())
