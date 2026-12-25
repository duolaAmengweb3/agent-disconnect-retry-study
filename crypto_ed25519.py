#!/usr/bin/env python3
"""RFC 8032 Ed25519 signing/verification and canonical invocation digest helpers.

Uses `cryptography` when installed and provides a zero-dependency pure-Python
RFC 8032 Ed25519 fallback so the experiment runs cleanly on any Python 3.9+ host.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )
    from cryptography.hazmat.primitives import serialization
    from cryptography.exceptions import InvalidSignature

    HAS_CRYPTOGRAPHY = True
except Exception:  # pragma: no cover - fallback path
    HAS_CRYPTOGRAPHY = False


# --- Pure-Python RFC 8032 Ed25519 reference fallback (zero dependencies) ---

_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P)
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if x % 2 != 0:
        x = _P - x
    return x


_BY = (4 * pow(5, _P - 2, _P)) % _P
_BX = _xrecover(_BY)
_B = (_BX % _P, _BY % _P, 1, (_BX * _BY) % _P)


def _edwards_add(
    P1: tuple[int, int, int, int], P2: tuple[int, int, int, int]
) -> tuple[int, int, int, int]:
    X1, Y1, Z1, T1 = P1
    X2, Y2, Z2, T2 = P2
    A = ((Y1 - X1) * (Y2 - X2)) % _P
    B = ((Y1 + X1) * (Y2 + X2)) % _P
    C = (2 * T1 * T2 * _D) % _P
    D = (2 * Z1 * Z2) % _P
    E = (B - A) % _P
    F = (D - C) % _P
    G = (D + C) % _P
    H = (B + A) % _P
    return ((E * F) % _P, (G * H) % _P, (F * G) % _P, (E * H) % _P)


def _scalarmult(
    P: tuple[int, int, int, int], e: int
) -> tuple[int, int, int, int]:
    Q = (0, 1, 1, 0)
    while e > 0:
        if e & 1:
            Q = _edwards_add(Q, P)
        P = _edwards_add(P, P)
        e >>= 1
    return Q


def _encodepoint(P: tuple[int, int, int, int]) -> bytes:
    X, Y, Z, _ = P
    zi = pow(Z, _P - 2, _P)
    x = (X * zi) % _P
    y = (Y * zi) % _P
    bits = y | ((x & 1) << 255)
    return bits.to_bytes(32, "little")


def _decodepoint(s: bytes) -> tuple[int, int, int, int]:
    if len(s) != 32:
        raise ValueError("invalid point length")
    y = int.from_bytes(s, "little")
    sign = (y >> 255) & 1
    y &= (1 << 255) - 1
    if y >= _P:
        raise ValueError("y out of range")
    xx = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if (x * x - xx) % _P != 0:
        raise ValueError("not a curve point")
    if (x & 1) != sign:
        if x == 0:
            raise ValueError("negative zero x")
        x = _P - x
    return (x, y, 1, (x * y) % _P)


def _pure_public_key(seed: bytes) -> bytes:
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return _encodepoint(_scalarmult(_B, a))


def _pure_sign(seed: bytes, msg: bytes) -> bytes:
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    prefix = h[32:]
    pk = _encodepoint(_scalarmult(_B, a))
    r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % _L
    R = _encodepoint(_scalarmult(_B, r))
    k = int.from_bytes(hashlib.sha512(R + pk + msg).digest(), "little") % _L
    S = (r + k * a) % _L
    return R + S.to_bytes(32, "little")


def _pure_verify(pk_bytes: bytes, msg: bytes, sig: bytes) -> bool:
    if len(pk_bytes) != 32 or len(sig) != 64:
        return False
    R_bytes = sig[:32]
    S = int.from_bytes(sig[32:], "little")
    if S >= _L:
        return False
    try:
        A = _decodepoint(pk_bytes)
        R = _decodepoint(R_bytes)
    except ValueError:
        return False
    k = int.from_bytes(hashlib.sha512(R_bytes + pk_bytes + msg).digest(), "little") % _L
    lhs = _scalarmult(_B, S)
    rhs = _edwards_add(R, _scalarmult(A, k))
    return _encodepoint(lhs) == _encodepoint(rhs)


# --- Public API ---


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def compute_invocation_digest(
    *,
    request_id: str,
    method: str,
    path: str,
    body_sha256: str,
    agent_kid: str,
) -> str:
    """Deterministic invocation digest binding outcome statements to an exact write call."""
    material = {
        "v": 1,
        "request_id": request_id,
        "method": method.upper(),
        "path": path,
        "body_sha256": body_sha256,
        "agent_kid": agent_kid,
    }
    return sha256_hex(canonical_json_bytes(material))


def derive_test_keypair(label: str) -> tuple[str, str]:
    """Deterministically derive a synthetic Ed25519 test keypair from a public label.

    Strictly for reproducible local tests; never use test-derived keys in production.
    Returns (seed_hex, public_key_hex).
    """
    seed = hashlib.sha256(f"disconnect-study-test-key-v1:{label}".encode("utf-8")).digest()
    if HAS_CRYPTOGRAPHY:
        priv = Ed25519PrivateKey.from_private_bytes(seed)
        pub = priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    else:
        pub = _pure_public_key(seed)
    return seed.hex(), pub.hex()


def sign_payload(seed_hex: str, payload: dict[str, Any], *, force_pure: bool = False) -> str:
    seed = bytes.fromhex(seed_hex)
    msg = canonical_json_bytes(payload)
    if HAS_CRYPTOGRAPHY and not force_pure:
        priv = Ed25519PrivateKey.from_private_bytes(seed)
        return priv.sign(msg).hex()
    return _pure_sign(seed, msg).hex()


def verify_payload(
    public_key_hex: str,
    payload: dict[str, Any],
    signature_hex: str,
    *,
    force_pure: bool = False,
) -> bool:
    try:
        pk = bytes.fromhex(public_key_hex)
        sig = bytes.fromhex(signature_hex)
    except ValueError:
        return False
    msg = canonical_json_bytes(payload)
    if HAS_CRYPTOGRAPHY and not force_pure:
        try:
            Ed25519PublicKey.from_public_bytes(pk).verify(sig, msg)
            return True
        except (InvalidSignature, ValueError):
            return False
    return _pure_verify(pk, msg, sig)


def build_test_key_bundle() -> tuple[dict[str, str], dict[str, dict[str, str]]]:
    """Return (private_seeds_by_kid, public_registry_by_kid).

    Verifiers receive ONLY public_registry_by_kid (never private_seeds_by_kid).
    """
    specs = [
        ("agent-host-cli", "op:agent-host.local", "invoker"),
        ("agent-host-observer", "op:agent-host.local", "observer"),
        ("ticket-service-v1", "op:ticket-service.local", "observer"),
    ]
    privs: dict[str, str] = {}
    pubs: dict[str, dict[str, str]] = {}
    for kid, operator, role in specs:
        seed_hex, pub_hex = derive_test_keypair(kid)
        privs[kid] = seed_hex
        pubs[kid] = {
            "kid": kid,
            "operator": operator,
            "role": role,
            "alg": "Ed25519",
            "public_key_hex": pub_hex,
        }
    return privs, pubs
