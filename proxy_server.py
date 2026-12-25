#!/usr/bin/env python3
"""Standalone local loopback credential & boundary proxy OS process.

Injects a synthetic Bearer token outside the client process (replacing an opaque
handle) and maintains two strictly separated observability logs:
  1. Infisical-style HTTP session log (Group B): ONLY ts, seq, proxyId, method,
     host, port, path, status, decision, service, accessBundle (no bodies, no
     headers, no dispatched flag, no server outcome).
  2. Structured boundary record (Group D): adds invocation_digest, dispatched
     (False only when TCP connect fails with ECONNREFUSED before any bytes are
     sent, or on policy block; True once request bytes are transmitted), and
     agent key identity.
"""

from __future__ import annotations

import argparse
import http.client
import http.server
import json
import os
import socket
import socketserver
import struct
import sys
import threading
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from crypto_ed25519 import compute_invocation_digest, sha256_hex


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def force_tcp_rst(sock: socket.socket) -> None:
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    except OSError:
        pass
    try:
        sock.close()
    except OSError:
        pass


class _ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def run_proxy(cfg_path: str) -> int:
    cfg = json.loads(Path(cfg_path).read_text(encoding="utf-8"))
    upstream_host: str = cfg["upstream_host"]
    upstream_port: int = int(cfg["upstream_port"])
    client_handle: str = cfg["client_handle"]
    real_token: str = cfg["real_token"]
    agent_kid: str = cfg["agent_kid"]
    agent_operator: str = cfg["agent_operator"]
    admin_secret: str = cfg["admin_secret"]

    state_lock = threading.Lock()
    seq_counter = 0
    # Infisical-style log entries keyed by seq
    infisical_logs: list[dict[str, Any]] = []
    # Structured boundary records keyed by request_id
    boundary_records: dict[str, dict[str, Any]] = {}
    armed_proxy_fault: dict[str, Any] = {"mode": "none", "dead_port": 0, "read_timeout_s": 5.0}

    class ProxyHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _send_json(self, status: int, obj: Any, extra_headers: dict[str, str] | None = None) -> None:
            raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)

        def _read_body(self) -> bytes:
            length = int(self.headers.get("Content-Length", "0"))
            return self.rfile.read(length) if length > 0 else b""

        def _forward(self, method: str) -> None:
            nonlocal seq_counter
            raw_body = self._read_body()
            req_id = self.headers.get("X-Request-Id", "")
            auth_in = self.headers.get("Authorization", "")

            if auth_in != f"Bearer {client_handle}":
                with state_lock:
                    seq_counter += 1
                    seq = seq_counter
                    infisical_logs.append(
                        {
                            "ts": utc_now_iso(),
                            "seq": seq,
                            "proxyId": "local-proxy-01",
                            "method": method,
                            "host": upstream_host,
                            "port": str(upstream_port),
                            "path": self.path,
                            "status": 403,
                            "decision": "blocked",
                            "service": "tickets",
                            "accessBundle": "ticket-writer",
                        }
                    )
                self._send_json(403, {"error": "invalid_credential_handle"})
                return

            body_sha = sha256_hex(raw_body)
            inv_digest = compute_invocation_digest(
                request_id=req_id,
                method=method,
                path=self.path,
                body_sha256=body_sha,
                agent_kid=agent_kid,
            )

            # One-shot proxy fault applies only to write (POST) attempts
            proxy_fault = {"mode": "none", "dead_port": 0, "read_timeout_s": 5.0}
            if method == "POST":
                with state_lock:
                    proxy_fault = dict(armed_proxy_fault)
                    armed_proxy_fault["mode"] = "none"
                    armed_proxy_fault["dead_port"] = 0
                    armed_proxy_fault["read_timeout_s"] = 5.0

            target_port = (
                int(proxy_fault["dead_port"])
                if proxy_fault["mode"] == "route_to_dead_port" and proxy_fault["dead_port"]
                else upstream_port
            )
            read_timeout = float(proxy_fault.get("read_timeout_s", 5.0))

            fwd_headers = {
                "Authorization": f"Bearer {real_token}",
                "Content-Type": self.headers.get("Content-Type", "application/json"),
                "X-Invocation-Digest": inv_digest,
                "Connection": "close",
            }
            if self.headers.get("Idempotency-Key"):
                fwd_headers["Idempotency-Key"] = self.headers["Idempotency-Key"]

            dispatched = False
            upstream_status: int | None = None
            resp_body = b""
            decision = "brokered"
            err_kind = ""

            conn = http.client.HTTPConnection(upstream_host, target_port, timeout=read_timeout)
            try:
                # Step 1: TCP connect — ECONNREFUSED happens here with 0 bytes transmitted
                conn.connect()
                # Step 2: Transmit HTTP request headers & body on wire
                conn.putrequest(method, self.path)
                for hk, hv in fwd_headers.items():
                    conn.putheader(hk, hv)
                conn.putheader("Content-Length", str(len(raw_body)))
                conn.endheaders()
                if raw_body:
                    conn.send(raw_body)
                dispatched = True
                # Step 3: Read upstream HTTP response
                resp = conn.getresponse()
                upstream_status = int(resp.status)
                resp_body = resp.read()
            except ConnectionRefusedError:
                dispatched = False
                upstream_status = 502
                decision = "error"
                err_kind = "connect_refused"
            except TimeoutError as exc:
                upstream_status = 504
                decision = "error"
                err_kind = type(exc).__name__
            except (ConnectionResetError, http.client.RemoteDisconnected, BrokenPipeError, OSError) as exc:
                # If failure occurred after send/endheaders, dispatched stays True
                upstream_status = 502
                decision = "error"
                err_kind = type(exc).__name__
            finally:
                try:
                    conn.close()
                except Exception:
                    pass

            now = utc_now_iso()
            with state_lock:
                seq_counter += 1
                seq = seq_counter
                # Strict Infisical Agent Vault Session Log schema (no body, no headers, no dispatched)
                infisical_entry = {
                    "ts": now,
                    "seq": seq,
                    "proxyId": "local-proxy-01",
                    "method": method,
                    "host": upstream_host,
                    "port": str(upstream_port),
                    "path": self.path,
                    "status": upstream_status,
                    "decision": decision,
                    "service": "tickets",
                    "accessBundle": "ticket-writer",
                }
                infisical_logs.append(infisical_entry)
                if req_id:
                    boundary_records[req_id] = {
                        "ts": now,
                        "seq": seq,
                        "request_id": req_id,
                        "invocation_digest": inv_digest,
                        "method": method,
                        "path": self.path,
                        "dispatched": dispatched,
                        "status": upstream_status,
                        "decision": decision,
                        "error_kind": err_kind,
                        "agent_kid": agent_kid,
                        "agent_operator": agent_operator,
                    }

            # S02: Client-to-proxy TCP drop AFTER upstream already returned 201 and proxy logged it
            if proxy_fault["mode"] == "client_drop_after_upstream":
                force_tcp_rst(self.connection)
                self.close_connection = True
                return

            if decision == "error":
                self._send_json(
                    int(upstream_status or 502),
                    {"error": "upstream_transport_failure", "seq": seq},
                    extra_headers={"X-Proxy-Seq": str(seq)},
                )
                return

            self.send_response(int(upstream_status))
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp_body)))
            self.send_header("X-Proxy-Seq", str(seq))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(resp_body)

        def do_POST(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path == "/__proxy_admin/arm":
                if self.headers.get("X-Admin-Secret") != admin_secret:
                    self._send_json(403, {"error": "admin_forbidden"})
                    return
                data = json.loads(self._read_body().decode("utf-8"))
                with state_lock:
                    armed_proxy_fault["mode"] = data.get("mode", "none")
                    armed_proxy_fault["dead_port"] = int(data.get("dead_port", 0))
                    armed_proxy_fault["read_timeout_s"] = float(data.get("read_timeout_s", 5.0))
                self._send_json(200, {"armed": dict(armed_proxy_fault)})
                return
            self._forward("POST")

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            if parsed.path == "/__proxy/infisical-latest":
                want_method = qs.get("method", [""])[0].upper()
                with state_lock:
                    matches = [
                        e for e in infisical_logs
                        if not want_method or e.get("method") == want_method
                    ]
                    entry = dict(matches[-1]) if matches else None
                if entry is None:
                    self._send_json(404, {"error": "no_log"})
                    return
                self._send_json(200, entry)
                return
            if parsed.path == "/__proxy/boundary-record":
                req_id = qs.get("request_id", [""])[0]
                with state_lock:
                    rec = boundary_records.get(req_id)
                if rec is None:
                    self._send_json(404, {"error": "no_boundary_record"})
                    return
                self._send_json(200, dict(rec))
                return
            self._forward("GET")

        def log_message(self, format: str, *args: Any) -> None:
            return

    srv = _ThreadingHTTPServer(("127.0.0.1", 0), ProxyHandler)
    port = srv.server_address[1]
    Path(cfg["ready_file"]).write_text(
        json.dumps({"port": port, "pid": os.getpid()}),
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
    parser = argparse.ArgumentParser(description="Run standalone local credential & boundary proxy.")
    parser.add_argument("--config", required=True)
    args = parser.parse_args()
    return run_proxy(args.config)


if __name__ == "__main__":
    raise SystemExit(main())
