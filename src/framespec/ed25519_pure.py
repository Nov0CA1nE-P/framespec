"""Pure-Python RFC 8032 Ed25519 digital signature implementation (zero external deps).

Suitable for offline license verification in commercial Python distributions where
shipping a symmetric HMAC secret would allow forgery.
NOTE: Verification runs in constant-structure integer arithmetic; signing should
only be executed on the developer's private issuer machine.
"""

import hashlib
import secrets
from typing import Optional, Tuple

# Curve parameters from RFC 8032 Section 5.1
_Q = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _Q - 2, _Q)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)

Point = Tuple[int, int, int, int]  # Extended coordinates (X, Y, Z, T)


def _sha512(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()


def _mod_inv(x: int) -> int:
    return pow(x, _Q - 2, _Q)


def _recover_x(y: int, sign: int) -> Optional[int]:
    if y >= _Q:
        return None
    x2 = ((y * y - 1) * _mod_inv(_D * y * y + 1)) % _Q
    if x2 == 0:
        return 0 if sign == 0 else None
    x = pow(x2, (_Q + 3) // 8, _Q)
    if (x * x - x2) % _Q != 0:
        x = (x * _I) % _Q
    if (x * x - x2) % _Q != 0:
        return None
    if (x & 1) != sign:
        x = _Q - x
    return x


_BY = (4 * _mod_inv(5)) % _Q
_BX = _recover_x(_BY, 0)
assert _BX is not None
_BASE: Point = (_BX, _BY, 1, (_BX * _BY) % _Q)
_NEUTRAL: Point = (0, 1, 1, 0)


def _point_add(p: Point, q: Point) -> Point:
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = ((y1 - x1) * (y2 - x2)) % _Q
    b = ((y1 + x1) * (y2 + x2)) % _Q
    c = (2 * _D * t1 * t2) % _Q
    d = (2 * z1 * z2) % _Q
    e = (b - a) % _Q
    f = (d - c) % _Q
    g = (d + c) % _Q
    h = (b + a) % _Q
    return ((e * f) % _Q, (g * h) % _Q, (f * g) % _Q, (e * h) % _Q)


def _point_mul(s: int, p: Point) -> Point:
    res = _NEUTRAL
    acc = p
    k = s
    while k > 0:
        if k & 1:
            res = _point_add(res, acc)
        acc = _point_add(acc, acc)
        k >>= 1
    return res


def _point_equal(p: Point, q: Point) -> bool:
    if (p[0] * q[2] - q[0] * p[2]) % _Q != 0:
        return False
    if (p[1] * q[2] - q[1] * p[2]) % _Q != 0:
        return False
    return True


def _point_encode(p: Point) -> bytes:
    zi = _mod_inv(p[2])
    x = (p[0] * zi) % _Q
    y = (p[1] * zi) % _Q
    enc = bytearray(y.to_bytes(32, "little"))
    if x & 1:
        enc[31] |= 0x80
    return bytes(enc)


def _point_decode(enc: bytes) -> Optional[Point]:
    if len(enc) != 32:
        return None
    y = int.from_bytes(enc, "little")
    sign = (y >> 255) & 1
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % _Q)


def _clamp_scalar(digest_prefix: bytes) -> int:
    arr = bytearray(digest_prefix[:32])
    arr[0] &= 248
    arr[31] &= 127
    arr[31] |= 64
    return int.from_bytes(arr, "little")


def public_key_from_seed(seed: bytes) -> bytes:
    """Derive 32-byte Ed25519 public key from 32-byte private seed."""
    if len(seed) != 32:
        raise ValueError(f"Ed25519 seed must be 32 bytes, got {len(seed)}")
    h = _sha512(seed)
    a = _clamp_scalar(h[:32])
    return _point_encode(_point_mul(a, _BASE))


def generate_keypair() -> Tuple[bytes, bytes]:
    """Generate a fresh random (seed32, pubkey32) Ed25519 keypair."""
    seed = secrets.token_bytes(32)
    return seed, public_key_from_seed(seed)


def sign(seed: bytes, message: bytes) -> bytes:
    """Sign message with 32-byte Ed25519 private seed; returns 64-byte signature."""
    if len(seed) != 32:
        raise ValueError(f"Ed25519 seed must be 32 bytes, got {len(seed)}")
    h = _sha512(seed)
    a = _clamp_scalar(h[:32])
    pub = _point_encode(_point_mul(a, _BASE))
    prefix = h[32:]
    r = int.from_bytes(_sha512(prefix + message), "little") % _L
    r_enc = _point_encode(_point_mul(r, _BASE))
    k = int.from_bytes(_sha512(r_enc + pub + message), "little") % _L
    s = (r + k * a) % _L
    return r_enc + s.to_bytes(32, "little")


def verify(pubkey: bytes, message: bytes, signature: bytes) -> bool:
    """Verify a 64-byte RFC 8032 Ed25519 signature. Never raises on malformed inputs."""
    try:
        if len(pubkey) != 32 or len(signature) != 64:
            return False
        a_pt = _point_decode(pubkey)
        if a_pt is None:
            return False
        r_enc = signature[:32]
        r_pt = _point_decode(r_enc)
        if r_pt is None:
            return False
        s = int.from_bytes(signature[32:], "little")
        if s >= _L:
            return False
        k = int.from_bytes(_sha512(r_enc + pubkey + message), "little") % _L
        lhs = _point_mul(s, _BASE)
        rhs = _point_add(r_pt, _point_mul(k, a_pt))
        return _point_equal(lhs, rhs)
    except Exception:
        return False
