"""Shamir's Secret Sharing over the prime field GF(p), p = 2**521 - 1.

Mathematical assumptions
------------------------
* p = 2**521 - 1 (Mersenne prime M521). A 32-byte secret is an integer below
  2**256, which is far below p, so it is a valid field element.
* split_secret embeds the secret as the constant term of a random polynomial of
  degree at most threshold - 1 whose other coefficients are uniform over GF(p)
  (secrets.randbelow); the leading coefficient is zero with probability 1/p.
  Any threshold - 1 shares are then statistically independent of the secret.
* Shares are evaluations at the distinct, non-zero indices 1..num_shares.
  Distinct indices below p make every Lagrange denominator invertible.
* reconstruct_secret interpolates at x = 0 (Lagrange) from exactly `threshold`
  shares.

Security limitations
--------------------
* Validation here is STRUCTURAL: types, formats, ranges, uniqueness, share
  count, and (when extra shares are supplied) polynomial consistency. It is NOT
  cryptographic share integrity or authentication. Plain Shamir sharing has
  neither: a holder of a share who knows the other shares can shift the
  reconstructed secret by a chosen amount, and the result can still be a valid
  32-byte value. Integrity and authenticity must be provided by the caller.
* The 2**256 range check on the recovered value rejects accidentally wrong or
  corrupted share sets. If an incorrect reconstruction is modelled as uniformly
  distributed over GF(p), it passes the check with probability about 2**-265.
  That model does not hold for a deliberate adversary, who can choose a
  modification that keeps the result in range, so the check offers no
  protection against one.
* Python integers are not constant-time, and Python offers no reliable way to
  erase secrets from memory. Side channels and memory wiping are out of scope.

Share format: "<index>-<y>" where <index> is a canonical decimal integer in
1..255 (no sign, no leading zeros) and <y> is exactly 131 lowercase hex digits,
the field value as a zero-padded integer below p.
"""

import secrets
from collections.abc import Sequence

PRIME: int = (1 << 521) - 1
SECRET_BYTES: int = 32
MAX_SHARES: int = 255

_Y_HEX_LEN: int = 131  # ceil(521 / 4)
_HEX_DIGITS = frozenset("0123456789abcdef")
_SECRET_LIMIT: int = 1 << (8 * SECRET_BYTES)


def _check_int(name: str, value: object) -> int:
    # bool is a subclass of int; reject it explicitly.
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int, got {type(value).__name__}")
    return value


def _check_threshold(threshold: object) -> int:
    t = _check_int("threshold", threshold)
    if not 2 <= t <= MAX_SHARES:
        raise ValueError(f"threshold must be between 2 and {MAX_SHARES}")
    return t


def split_secret(secret: bytes, *, threshold: int, num_shares: int) -> list[str]:
    """Split a 32-byte secret into `num_shares` shares, any `threshold` of which
    reconstruct it.

    Requires 2 <= threshold <= num_shares <= 255. Raises TypeError for wrongly
    typed arguments and ValueError for out-of-range values or a secret that is
    not exactly 32 bytes. Returns share strings of the form "<index>-<y>".
    """
    if not isinstance(secret, bytes):
        raise TypeError(f"secret must be bytes, got {type(secret).__name__}")
    if len(secret) != SECRET_BYTES:
        raise ValueError(f"secret must be exactly {SECRET_BYTES} bytes")
    k = _check_threshold(threshold)
    n = _check_int("num_shares", num_shares)
    if not k <= n <= MAX_SHARES:
        raise ValueError(f"num_shares must be between threshold and {MAX_SHARES}")

    coeffs = [int.from_bytes(secret, "big")]
    coeffs += [secrets.randbelow(PRIME) for _ in range(k - 1)]

    def _poly(x: int) -> int:
        res = 0
        for power, coef in enumerate(coeffs):
            res = (res + coef * pow(x, power, PRIME)) % PRIME
        return res

    return [f"{i}-{_poly(i):0{_Y_HEX_LEN}x}" for i in range(1, n + 1)]


def _parse_share(share: str) -> tuple[int, int]:
    """Strictly parse "<index>-<y>" into (index, y). Raises TypeError/ValueError."""
    if not isinstance(share, str):
        raise TypeError(f"share must be str, got {type(share).__name__}")
    parts = share.split("-")
    if len(parts) != 2:
        raise ValueError("malformed share: expected '<index>-<y>'")
    idx_s, y_s = parts
    if len(idx_s) > 3 or not (idx_s.isascii() and idx_s.isdecimal()) or idx_s[0] == "0":
        raise ValueError("malformed share: index must be a canonical decimal integer")
    index = int(idx_s)
    if not 1 <= index <= MAX_SHARES:
        raise ValueError(f"share index must be between 1 and {MAX_SHARES}")
    if len(y_s) != _Y_HEX_LEN or not _HEX_DIGITS.issuperset(y_s):
        raise ValueError(
            f"malformed share: value must be {_Y_HEX_LEN} lowercase hex digits"
        )
    y = int(y_s, 16)
    if y >= PRIME:
        raise ValueError("share value is outside the field")
    return index, y


def _lagrange_at(points: Sequence[tuple[int, int]], x: int) -> int:
    """Evaluate at x the unique polynomial through `points` (distinct x-coords)."""
    total = 0
    for j, (xj, yj) in enumerate(points):
        num = 1
        den = 1
        for m, (xm, _) in enumerate(points):
            if m != j:
                num = (num * (x - xm)) % PRIME
                den = (den * (xj - xm)) % PRIME
        total = (total + yj * num * pow(den, -1, PRIME)) % PRIME
    return total


def reconstruct_secret(shares: Sequence[str], *, threshold: int) -> bytes:
    """Reconstruct the 32-byte secret from at least `threshold` shares.

    `threshold` is supplied by the caller (shares do not carry it). The secret is
    interpolated from the `threshold` lowest-index shares; any additional shares
    must lie on the same polynomial. Raises TypeError for wrongly typed input and
    ValueError for malformed, duplicate or insufficient shares, inconsistent
    extra shares, or a recovered value that is not a valid 32-byte secret.

    Structural validation only: this does not authenticate shares or prove
    integrity (see the module docstring).
    """
    k = _check_threshold(threshold)
    if isinstance(shares, (str, bytes)) or not isinstance(shares, Sequence):
        raise TypeError("shares must be a sequence of str")

    points = [_parse_share(s) for s in shares]
    indices = [i for i, _ in points]
    if len(set(indices)) != len(indices):
        raise ValueError("duplicate share index")
    if len(points) < k:
        raise ValueError(f"insufficient shares: need {k}, got {len(points)}")

    points.sort()
    base, extra = points[:k], points[k:]
    secret_int = _lagrange_at(base, 0)

    for x, y in extra:
        if _lagrange_at(base, x) != y:
            raise ValueError("inconsistent shares: extra share is off the polynomial")
    if secret_int >= _SECRET_LIMIT:
        raise ValueError("shares do not reconstruct a valid 32-byte secret")
    return secret_int.to_bytes(SECRET_BYTES, "big")
