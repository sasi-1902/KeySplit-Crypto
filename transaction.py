"""Single-process simulation of threshold key distribution and retrieval.

A dealer generates a 32-byte transaction key, splits it with shamir.py and
encrypts one share to each participant. For each session the dealer also
installs a grant in the participant's own state: the encrypted share plus the
public key of the requester authorised for that session. A requesting user then
asks every participant for its share; each participant checks the request
against its grant, decrypts its share and returns it signed. The dealer accepts
only authenticated responses and reconstructs the key once enough are accepted.

Terminology. These three things are easily conflated and must stay separate:

* Authenticated response: the response signature verifies under the registered
  public key of the expected participant, over a transcript bound to this
  session, this participant and this request's nonce. It proves who signed and
  for which request. It does not show that the share inside is right.
* Structurally valid share: the share parses and is consistent under shamir.py
  (format, ranges, unique indices, surplus shares on the same polynomial). This
  is checked only at reconstruction and is not cryptographic evidence of
  anything.
* Authentic share: the share equals the one the dealer issued. NOT established
  by this module. A participant (or anyone holding its signing key) can sign a
  wrong share; that is an authenticated response carrying an inauthentic share,
  and it may even be structurally valid. See shamir.py.

Participant authentication means the participant proved possession of its
registered signing key over a fresh challenge (the request nonce); it is only as
strong as the registry mapping IDs to keys. In the other direction, participants
authenticate the requester's key only; there is no user management.

Session binding: a participant answers a request only for a session it holds a
grant for, verifies the request signature against the requester key stored in
that grant (never against anything carried by the request), and decrypts only
the ciphertext stored in that grant. Requests for unknown or closed sessions are
refused. Grants are removed when the run ends.

Trust assumptions: everything runs in one process, so the dealer sees every
private key and plaintext share and encrypting shares protects nothing in
practice (it models transport only). Participant grants and the registry of
signing public keys are trusted simulation state. Keys are ephemeral and never
written to disk. Python cannot reliably erase secrets from memory, so no wiping
is attempted. Replay protection (a per-participant set of seen nonces and a
timestamp window) lives in memory only.

Simulation limitation: Participant.seen_nonces is never pruned, so it grows by
one entry per accepted request for the lifetime of the Participant object. That
is acceptable for a short-lived simulation; a long-running participant would
drop nonces older than the timestamp window, since older requests are refused
anyway.
"""

import hmac
import logging
import secrets
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey

from logging_utils import setup_logging
from shamir import PRIME, reconstruct_secret, split_secret

log = logging.getLogger("keysplit.transaction")

Behavior = Literal["offline", "bad_signature", "tampered_share"]
Status = Literal["success", "insufficient_shares", "reconstruction_failed"]

BEHAVIORS = frozenset({"offline", "bad_signature", "tampered_share"})
# Encoded shares are at most 135 bytes ('255-' + 131 hex digits). OAEP-SHA256 holds
# key_bytes - 66 bytes, so at least 201 bytes (1608 bits) are needed: 2048 bits
# (190 bytes of capacity) is the smallest standard size that fits.
MIN_KEY_SIZE = 2048
REQUEST_WINDOW_SECONDS = 60

_REQUEST_TAG = b"keysplit-request-v1"
_RESPONSE_TAG = b"keysplit-response-v1"
_OAEP = padding.OAEP(
    mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None
)
_PSS = padding.PSS(
    mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH
)


# === Data types ===

@dataclass(frozen=True)
class ShareGrant:
    """Trusted per-session state held by a participant, installed by the dealer."""
    encrypted_share: bytes
    requester_pub: RSAPublicKey


@dataclass(frozen=True)
class Participant:
    id: str
    enc_key: RSAPrivateKey
    sign_key: RSAPrivateKey
    # Open sessions: session_id -> grant. Never populated from a request.
    sessions: dict[str, ShareGrant] = field(default_factory=dict, compare=False, repr=False)
    # Nonces already served. Persists for the life of the Participant object and is
    # never pruned (unbounded growth: a simulation limitation, see module docstring).
    seen_nonces: set[str] = field(default_factory=set, compare=False, repr=False)


@dataclass(frozen=True)
class ShareRequest:
    session_id: str
    entity_id: str
    nonce: str
    timestamp: int
    signature: bytes


@dataclass(frozen=True)
class ShareResponse:
    entity_id: str
    session_id: str
    nonce: str
    share: str
    signature: bytes


@dataclass(frozen=True)
class TransactionResult:
    status: Status
    threshold: int
    accepted: list[str]        # participants with authenticated responses (shares not
                               # proven authentic)
    rejected: dict[str, str]   # participant ID -> reason
    key_matched: bool | None   # None unless reconstruction produced a key


# === Keys and encoding ===

def _encode(*fields: bytes) -> bytes:
    """Length-prefix each field so field boundaries cannot be confused."""
    return b"".join(len(f).to_bytes(4, "big") + f for f in fields)


def _new_rsa_key(key_size: int = MIN_KEY_SIZE) -> RSAPrivateKey:
    if key_size < MIN_KEY_SIZE:
        raise ValueError(f"key_size must be at least {MIN_KEY_SIZE}")
    return rsa.generate_private_key(public_exponent=65537, key_size=key_size)


def _check_unique_ids(ids: Sequence[str]) -> None:
    for i in ids:
        if not isinstance(i, str) or not i:
            raise ValueError("participant IDs must be non-empty strings")
    if len(set(ids)) != len(ids):
        raise ValueError("duplicate participant IDs")


def generate_transaction_key() -> bytes:
    return secrets.token_bytes(32)


def generate_user_key(key_size: int = MIN_KEY_SIZE) -> RSAPrivateKey:
    return _new_rsa_key(key_size)


def generate_participants(ids: Sequence[str], key_size: int = MIN_KEY_SIZE) -> list[Participant]:
    """Create participants with separate ephemeral encryption and signing keys."""
    _check_unique_ids(ids)
    return [Participant(i, _new_rsa_key(key_size), _new_rsa_key(key_size)) for i in ids]


def encrypt_share(share: str, pub: RSAPublicKey) -> bytes:
    return pub.encrypt(share.encode("ascii"), _OAEP)


def grant_share(
    p: Participant, session_id: str, encrypted_share: bytes, requester_pub: RSAPublicKey
) -> None:
    """Dealer side: open a session on a participant.

    Rejects a session ID that is currently active on this participant. Uniqueness
    over history is NOT enforced: once a session is closed its ID could be granted
    again, so callers must supply fresh IDs (run_transaction uses 128 random bits).
    Replays of old requests are still stopped by Participant.seen_nonces.
    """
    if session_id in p.sessions:
        raise ValueError("session already exists")
    p.sessions[session_id] = ShareGrant(encrypted_share, requester_pub)


# === Request / response protocol ===

def _request_transcript(session_id: str, entity_id: str, nonce: str, timestamp: int) -> bytes:
    return _encode(
        _REQUEST_TAG, session_id.encode(), entity_id.encode(), nonce.encode(),
        str(timestamp).encode(),
    )


def _response_transcript(session_id: str, entity_id: str, nonce: str, share: str) -> bytes:
    return _encode(
        _RESPONSE_TAG, session_id.encode(), entity_id.encode(), nonce.encode(),
        share.encode(),
    )


def sign_request(user_key: RSAPrivateKey, session_id: str, entity_id: str, *, now: float) -> ShareRequest:
    """Create a request bound to one session and one participant, with a fresh nonce."""
    nonce = secrets.token_hex(16)
    timestamp = int(now)
    sig = user_key.sign(
        _request_transcript(session_id, entity_id, nonce, timestamp), _PSS, hashes.SHA256()
    )
    return ShareRequest(session_id, entity_id, nonce, timestamp, sig)


def _tamper(share: str) -> str:
    """Return a well-formed share whose value is altered (deterministic, large shift)."""
    index, y_hex = share.split("-")
    y = (int(y_hex, 16) + (1 << 300)) % PRIME
    return f"{index}-{y:0{len(y_hex)}x}"


def respond_to_request(
    p: Participant,
    request: ShareRequest,
    *,
    now: float,
    behavior: Behavior | None = None,
) -> ShareResponse:
    """Participant side: refuse (ValueError) unless the request is for an open
    session, is signed by that session's authorised requester, and is fresh;
    then decrypt the session's share and return it signed.

    The requester key and ciphertext come from the participant's own grant for
    request.session_id, never from the request itself.

    `behavior` simulates a faulty participant ("bad_signature" or
    "tampered_share"); "offline" is handled by the caller, which never calls this.
    """
    if request.entity_id != p.id:
        raise ValueError("request addressed to a different participant")
    grant = p.sessions.get(request.session_id)
    if grant is None:
        raise ValueError("unknown session")
    try:
        grant.requester_pub.verify(
            request.signature,
            _request_transcript(
                request.session_id, request.entity_id, request.nonce, request.timestamp
            ),
            _PSS,
            hashes.SHA256(),
        )
    except InvalidSignature:
        raise ValueError("invalid request signature") from None
    if abs(now - request.timestamp) > REQUEST_WINDOW_SECONDS:
        raise ValueError("request outside time window")
    if request.nonce in p.seen_nonces:
        raise ValueError("replayed request nonce")
    p.seen_nonces.add(request.nonce)  # recorded only after authentication succeeds

    share = p.enc_key.decrypt(grant.encrypted_share, _OAEP).decode("ascii")
    if behavior == "tampered_share":
        share = _tamper(share)  # signed below with the participant's own valid key
    sig = p.sign_key.sign(
        _response_transcript(request.session_id, p.id, request.nonce, share),
        _PSS,
        hashes.SHA256(),
    )
    if behavior == "bad_signature":
        sig = sig[:-1] + bytes([sig[-1] ^ 1])
    return ShareResponse(p.id, request.session_id, request.nonce, share, sig)


def verify_response(
    resp: ShareResponse, request: ShareRequest, signer_pub: RSAPublicKey, expected_index: int
) -> str | None:
    """Dealer side: return None if the response is authenticated, else the reason.

    Checks that the response is bound to this request and signed by the
    participant's registered key, and that it carries the assigned index. It says
    nothing about whether the share is structurally valid or authentic.
    """
    if resp.entity_id != request.entity_id:
        return "participant mismatch"
    if resp.session_id != request.session_id:
        return "session mismatch"
    if resp.nonce != request.nonce:
        return "nonce mismatch"
    if not isinstance(resp.share, str):
        return "malformed share"
    try:
        signer_pub.verify(
            resp.signature,
            _response_transcript(resp.session_id, resp.entity_id, resp.nonce, resp.share),
            _PSS,
            hashes.SHA256(),
        )
    except InvalidSignature:
        return "invalid signature"
    if not resp.share.startswith(f"{expected_index}-"):
        return "share index mismatch"
    return None


# === Orchestration ===

def run_transaction(
    participants: Sequence[Participant],
    user_key: RSAPrivateKey,
    *,
    threshold: int,
    behaviors: Mapping[str, Behavior] | None = None,
    now: Callable[[], float] = time.time,
) -> TransactionResult:
    """Deal a fresh key, collect and verify shares, and try to reconstruct it.

    The reconstructed key is compared with the original in constant time and
    never returned or logged.
    """
    ids = [p.id for p in participants]
    _check_unique_ids(ids)
    behaviors = dict(behaviors or {})
    unknown = set(behaviors) - set(ids)
    if unknown:
        raise ValueError("behaviors reference unknown participants")
    if any(b not in BEHAVIORS for b in behaviors.values()):
        raise ValueError(f"unknown behavior; expected one of {sorted(BEHAVIORS)}")

    session_id = secrets.token_hex(16)
    tx_key = generate_transaction_key()
    shares = split_secret(tx_key, threshold=threshold, num_shares=len(participants))
    encrypted = {
        p.id: encrypt_share(sh, p.enc_key.public_key()) for p, sh in zip(participants, shares)
    }
    requester_pub = user_key.public_key()
    registry = {p.id: p.sign_key.public_key() for p in participants}
    accepted: dict[str, str] = {}
    rejected: dict[str, str] = {}
    installed: list[Participant] = []  # only grants this run actually installed
    try:
        for p in participants:
            grant_share(p, session_id, encrypted[p.id], requester_pub)
            installed.append(p)
        log.info("session=%s dealt shares: participants=%d threshold=%d",
                 session_id, len(participants), threshold)

        for index, p in enumerate(participants, start=1):
            behavior = behaviors.get(p.id)
            if behavior == "offline":
                rejected[p.id] = "offline"
                continue
            t = now()
            request = sign_request(user_key, session_id, p.id, now=t)
            try:
                resp = respond_to_request(p, request, now=t, behavior=behavior)
            except ValueError as exc:
                rejected[p.id] = f"participant refused: {exc}"
                continue
            reason = verify_response(resp, request, registry[p.id], index)
            if reason is None:
                accepted[p.id] = resp.share
            else:
                rejected[p.id] = reason
    finally:
        # Close what this run opened, even if installation or collection failed
        # part-way. Grants this run did not install (e.g. a pre-existing grant that
        # made grant_share refuse) are left untouched.
        for p in installed:
            p.sessions.pop(session_id, None)

    for pid, reason in rejected.items():
        log.warning("session=%s participant=%s rejected: %s", session_id, pid, reason)
    log.info("session=%s accepted=%s", session_id, list(accepted))

    def result(status: Status, key_matched: bool | None = None) -> TransactionResult:
        log.info("session=%s status=%s key_matched=%s", session_id, status, key_matched)
        return TransactionResult(status, threshold, list(accepted), dict(rejected), key_matched)

    if len(accepted) < threshold:
        return result("insufficient_shares")
    try:
        recovered = reconstruct_secret(list(accepted.values()), threshold=threshold)
    except ValueError as exc:
        log.warning("session=%s reconstruction rejected: %s", session_id, exc)
        return result("reconstruction_failed")
    matched = hmac.compare_digest(recovered, tx_key)
    return result("success" if matched else "reconstruction_failed", matched)


# === Demonstration ===

def main() -> int:
    setup_logging()
    participants = generate_participants([f"entity{i}" for i in range(1, 6)])
    user_key = generate_user_key()
    scenarios: list[tuple[str, dict[str, Behavior], Status]] = [
        ("A: all participants online", {}, "success"),
        (
            "B: three of five participants offline",
            {"entity3": "offline", "entity4": "offline", "entity5": "offline"},
            "insufficient_shares",
        ),
    ]
    all_as_expected = True
    for name, behaviors, expected in scenarios:
        result = run_transaction(participants, user_key, threshold=3, behaviors=behaviors)
        print(f"Scenario {name}")
        print(f"  threshold:   {result.threshold}")
        print(f"  accepted:    {result.accepted}")
        print(f"  rejected:    {result.rejected}")
        print(f"  status:      {result.status}")
        print(f"  key matched: {result.key_matched}")
        all_as_expected &= result.status == expected
    return 0 if all_as_expected else 1


if __name__ == "__main__":
    raise SystemExit(main())
