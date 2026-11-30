"""Integration tests for transaction.py.

RSA keys are generated once per module and shared; every test builds fresh
Participant objects from them, so sessions and seen nonces never leak between
tests. Dealing is made deterministic (fixed key and polynomial coefficients)
wherever an outcome depends on the shares, and the clock is always injected.
"""

import dataclasses
import itertools
import os
import re
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

import shamir
import transaction as t

NOW = 1_000_000.0
IDS = [f"entity{i}" for i in range(1, 6)]
SHARE_A = "1-" + "a" * 131
SHARE_B = "1-" + "b" * 131
FIXED_KEY = bytes.fromhex("0000" + "ab" * 30)
C1, C2 = shamir.PRIME // 3, shamir.PRIME // 5
LONG_HEX = re.compile(r"[0-9a-fA-F]{40,}")
OAEP = padding.OAEP(
    mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None
)


# --------------------------------------------------------------------------
# Fixtures and helpers
# --------------------------------------------------------------------------

@pytest.fixture(scope="module")
def pool():
    def new_key():
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)

    return SimpleNamespace(
        enc=[new_key() for _ in IDS],
        sign=[new_key() for _ in IDS],
        user=new_key(),
        other_user=new_key(),
    )


def make_participants(pool):
    return [t.Participant(i, e, s) for i, e, s in zip(IDS, pool.enc, pool.sign)]


@pytest.fixture
def participants(pool):
    return make_participants(pool)


@pytest.fixture
def user_key(pool):
    return pool.user


@pytest.fixture
def fixed_dealing(monkeypatch):
    """Fixed transaction key and polynomial coefficients (threshold 3)."""
    coefficients = itertools.cycle([C1, C2])
    monkeypatch.setattr(t, "generate_transaction_key", lambda: FIXED_KEY)
    monkeypatch.setattr(shamir.secrets, "randbelow", lambda n: next(coefficients))


def clock():
    return NOW


def run(participants, user_key, behaviors=None, threshold=3):
    return t.run_transaction(
        participants, user_key, threshold=threshold, behaviors=behaviors, now=clock
    )


def open_session(p, session_id, requester_key, share=SHARE_A):
    t.grant_share(
        p, session_id, t.encrypt_share(share, p.enc_key.public_key()),
        requester_key.public_key(),
    )


def make_request(requester_key, session_id, p, now=NOW):
    return t.sign_request(requester_key, session_id, p.id, now=now)


def refusal(p, request, now=NOW):
    with pytest.raises(ValueError) as info:
        t.respond_to_request(p, request, now=now)
    return str(info.value)


def flip_last_byte(data: bytes) -> bytes:
    return data[:-1] + bytes([data[-1] ^ 1])


# --------------------------------------------------------------------------
# 1. Transaction outcomes
# --------------------------------------------------------------------------

def test_successful_reconstruction(participants, user_key):
    result = run(participants, user_key)
    assert result.status == "success"
    assert result.threshold == 3
    assert result.accepted == IDS
    assert result.rejected == {}
    assert result.key_matched is True


@pytest.mark.parametrize("threshold,offline", [(2, 3), (3, 2), (5, 0), (4, 1)])
def test_exactly_threshold_participants_suffice(participants, user_key, threshold, offline):
    behaviors = {i: "offline" for i in IDS[len(IDS) - offline:]}
    result = run(participants, user_key, behaviors, threshold=threshold)
    assert result.status == "success"
    assert result.accepted == IDS[: threshold]
    assert result.key_matched is True


@pytest.mark.parametrize("offline_count", [3, 4, 5])
def test_insufficient_participants(participants, user_key, offline_count):
    offline = IDS[len(IDS) - offline_count:]
    result = run(participants, user_key, {i: "offline" for i in offline})
    assert result.status == "insufficient_shares"
    assert result.accepted == IDS[: len(IDS) - offline_count]
    assert result.rejected == {i: "offline" for i in offline}
    assert result.key_matched is None


def test_invalid_response_signature_is_rejected_without_blocking_success(participants, user_key):
    result = run(participants, user_key, {"entity1": "bad_signature"})
    assert result.rejected == {"entity1": "invalid signature"}
    assert result.accepted == IDS[1:]
    assert result.status == "success"


def test_invalid_signatures_can_cause_insufficient_shares(participants, user_key):
    behaviors = {"entity1": "bad_signature", "entity2": "bad_signature", "entity3": "offline",
                 "entity4": "bad_signature"}
    result = run(participants, user_key, behaviors)
    assert result.status == "insufficient_shares"
    assert result.accepted == ["entity5"]
    assert result.rejected == {
        "entity1": "invalid signature", "entity2": "invalid signature",
        "entity3": "offline", "entity4": "invalid signature",
    }


@pytest.mark.parametrize(
    "offline,victim,expected_log",
    [
        pytest.param(("entity4", "entity5"), "entity1", "valid 32-byte secret", id="exact-threshold-first"),
        pytest.param(("entity4", "entity5"), "entity3", "valid 32-byte secret", id="exact-threshold-last"),
        pytest.param((), "entity1", "inconsistent shares", id="surplus-base-share"),
        pytest.param((), "entity5", "inconsistent shares", id="surplus-extra-share"),
    ],
)
def test_authenticated_but_tampered_share(
    participants, user_key, fixed_dealing, caplog, offline, victim, expected_log
):
    caplog.set_level("INFO", logger="keysplit.transaction")
    behaviors = {i: "offline" for i in offline} | {victim: "tampered_share"}
    result = run(participants, user_key, behaviors)
    # The tampered response is authenticated: signatures cannot reveal a bad share.
    assert victim in result.accepted
    assert result.rejected == {i: "offline" for i in offline}
    # Only the later structural check at reconstruction notices.
    assert result.status == "reconstruction_failed"
    assert result.key_matched is None
    assert expected_log in caplog.text


def test_tampered_share_is_well_formed_but_different(pool, user_key):
    p = make_participants(pool)[0]
    open_session(p, "S", user_key)
    honest = t.respond_to_request(p, make_request(user_key, "S", p), now=NOW)
    tampered = t.respond_to_request(p, make_request(user_key, "S", p), now=NOW, behavior="tampered_share")
    assert honest.share == SHARE_A
    assert tampered.share != honest.share
    assert tampered.share.startswith("1-") and len(tampered.share) == len(honest.share)
    assert int(tampered.share.split("-")[1], 16) < shamir.PRIME


def test_result_fields_do_not_include_key_material():
    assert {f.name for f in dataclasses.fields(t.TransactionResult)} == {
        "status", "threshold", "accepted", "rejected", "key_matched",
    }


@pytest.mark.parametrize("threshold", [1, 6, 0, 256])
def test_invalid_threshold_is_rejected_before_any_session_opens(participants, user_key, threshold):
    with pytest.raises(ValueError):
        run(participants, user_key, threshold=threshold)
    assert all(not p.sessions for p in participants)


# --------------------------------------------------------------------------
# 2. Cryptographic operations
# --------------------------------------------------------------------------

@pytest.mark.parametrize("share", [SHARE_A, "255-" + "f" * 131, "2-" + "0" * 131])
def test_oaep_round_trip(pool, share):
    ciphertext = t.encrypt_share(share, pool.enc[0].public_key())
    assert pool.enc[0].decrypt(ciphertext, OAEP).decode() == share


def test_oaep_rejects_wrong_key_and_modified_ciphertext(pool):
    ciphertext = t.encrypt_share(SHARE_A, pool.enc[0].public_key())
    with pytest.raises(ValueError):
        pool.enc[1].decrypt(ciphertext, OAEP)
    with pytest.raises(ValueError):
        pool.enc[0].decrypt(flip_last_byte(ciphertext), OAEP)


def test_oaep_capacity_is_190_bytes_for_2048_bit_keys(pool):
    pub = pool.enc[0].public_key()
    assert t.encrypt_share("x" * 190, pub)
    with pytest.raises(ValueError):
        t.encrypt_share("x" * 191, pub)


def test_participant_cannot_decrypt_another_participants_share(pool, user_key):
    p0, p1 = make_participants(pool)[:2]
    # A grant holding a ciphertext meant for p0 is useless to p1.
    t.grant_share(p1, "S", t.encrypt_share(SHARE_A, p0.enc_key.public_key()), user_key.public_key())
    with pytest.raises(ValueError):
        t.respond_to_request(p1, make_request(user_key, "S", p1), now=NOW)


def test_generate_participants_creates_distinct_ephemeral_2048_bit_keys():
    first = t.generate_participants(["a", "b"])
    second = t.generate_participants(["a", "b"])
    keys = [k for p in first + second for k in (p.enc_key, p.sign_key)]
    assert len({k.public_key().public_numbers().n for k in keys}) == 8
    assert all(k.key_size == 2048 for k in keys)
    assert [p.id for p in first] == ["a", "b"]


def test_key_size_below_2048_is_rejected():
    with pytest.raises(ValueError, match="key_size"):
        t.generate_participants(["a"], key_size=1024)
    with pytest.raises(ValueError, match="key_size"):
        t.generate_user_key(1024)


def _honest_exchange(p, user_key):
    open_session(p, "S", user_key)
    request = make_request(user_key, "S", p)
    return request, t.respond_to_request(p, request, now=NOW)


def test_honest_response_verifies(pool, user_key):
    p = make_participants(pool)[0]
    request, response = _honest_exchange(p, user_key)
    assert t.verify_response(response, request, p.sign_key.public_key(), 1) is None


@pytest.mark.parametrize(
    "change,reason",
    [
        pytest.param({"share": "1-" + "1" * 131}, "invalid signature", id="share"),
        pytest.param({"signature": b"\x00" * 256}, "invalid signature", id="zeroed-signature"),
        pytest.param({"entity_id": "entity2"}, "participant mismatch", id="participant"),
        pytest.param({"session_id": "other"}, "session mismatch", id="session"),
        pytest.param({"nonce": "other"}, "nonce mismatch", id="nonce"),
        pytest.param({"share": 5}, "malformed share", id="non-str-share"),
    ],
)
def test_modified_response_is_rejected(pool, user_key, change, reason):
    p = make_participants(pool)[0]
    request, response = _honest_exchange(p, user_key)
    forged = dataclasses.replace(response, **change)
    assert t.verify_response(forged, request, p.sign_key.public_key(), 1) == reason


def test_response_signature_bit_flip_is_rejected(pool, user_key):
    p = make_participants(pool)[0]
    request, response = _honest_exchange(p, user_key)
    forged = dataclasses.replace(response, signature=flip_last_byte(response.signature))
    assert t.verify_response(forged, request, p.sign_key.public_key(), 1) == "invalid signature"


def test_response_rejected_under_wrong_signer_key_or_index(pool, user_key):
    p = make_participants(pool)[0]
    request, response = _honest_exchange(p, user_key)
    assert t.verify_response(response, request, pool.sign[1].public_key(), 1) == "invalid signature"
    assert t.verify_response(response, request, pool.enc[0].public_key(), 1) == "invalid signature"
    assert t.verify_response(response, request, p.sign_key.public_key(), 2) == "share index mismatch"


@pytest.mark.parametrize(
    "change,message",
    [
        pytest.param({"nonce": "other"}, "invalid request signature", id="nonce"),
        pytest.param({"timestamp": int(NOW) + 1}, "invalid request signature", id="timestamp"),
        pytest.param({"session_id": "B"}, "invalid request signature", id="session"),
        pytest.param({"signature": b"\x00" * 256}, "invalid request signature", id="zeroed-signature"),
        pytest.param({"entity_id": "entity2"}, "different participant", id="participant"),
    ],
)
def test_modified_request_is_refused(pool, change, message):
    p = make_participants(pool)[0]
    open_session(p, "A", pool.user)
    open_session(p, "B", pool.user, SHARE_B)  # same requester: only the signed fields differ
    request = make_request(pool.user, "A", p)
    assert message in refusal(p, dataclasses.replace(request, **change))


def test_request_signature_bit_flip_is_refused(pool, user_key):
    p = make_participants(pool)[0]
    open_session(p, "S", user_key)
    request = make_request(user_key, "S", p)
    forged = dataclasses.replace(request, signature=flip_last_byte(request.signature))
    assert "invalid request signature" in refusal(p, forged)


# --------------------------------------------------------------------------
# 3. Protocol validation
# --------------------------------------------------------------------------

def test_wrong_requester_is_refused(pool, user_key):
    p = make_participants(pool)[0]
    open_session(p, "S", user_key)
    assert "invalid request signature" in refusal(p, make_request(pool.other_user, "S", p))


def test_request_addressed_to_another_participant_is_refused(pool, user_key):
    p, other = make_participants(pool)[:2]
    open_session(p, "S", user_key)
    assert "different participant" in refusal(p, make_request(user_key, "S", other))


def test_unknown_session_is_refused(pool, user_key):
    p = make_participants(pool)[0]
    open_session(p, "S", user_key)
    assert "unknown session" in refusal(p, make_request(user_key, "nope", p))


def test_duplicate_session_is_refused_and_original_grant_survives(pool, user_key):
    p = make_participants(pool)[0]
    open_session(p, "S", user_key, SHARE_A)
    with pytest.raises(ValueError, match="already exists"):
        open_session(p, "S", pool.other_user, SHARE_B)
    response = t.respond_to_request(p, make_request(user_key, "S", p), now=NOW)
    assert response.share == SHARE_A  # not replaced by the second grant
    assert "invalid request signature" in refusal(p, make_request(pool.other_user, "S", p))


def test_closed_session_is_refused(pool, user_key):
    p = make_participants(pool)[0]
    open_session(p, "S", user_key)
    request = make_request(user_key, "S", p)
    del p.sessions["S"]
    assert "unknown session" in refusal(p, request)


def test_session_closed_by_run_refuses_recorded_requests(participants, user_key, monkeypatch):
    recorded = []
    real = t.respond_to_request

    def spy(p, request, **kwargs):
        recorded.append((p, request))
        return real(p, request, **kwargs)

    monkeypatch.setattr(t, "respond_to_request", spy)
    assert run(participants, user_key).status == "success"
    assert len(recorded) == 5
    for p, request in list(recorded):  # copy: refusal() goes through the spy and appends
        assert "unknown session" in refusal(p, request)


def test_cross_session_requests_are_refused(pool):
    p = make_participants(pool)[0]
    open_session(p, "A", pool.user, SHARE_A)
    open_session(p, "B", pool.other_user, SHARE_B)
    assert t.respond_to_request(p, make_request(pool.user, "A", p), now=NOW).share == SHARE_A
    assert t.respond_to_request(p, make_request(pool.other_user, "B", p), now=NOW).share == SHARE_B
    # Each requester is authorised for its own session only.
    assert "invalid request signature" in refusal(p, make_request(pool.user, "B", p))
    assert "invalid request signature" in refusal(p, make_request(pool.other_user, "A", p))
    # Relabelling a signed request with the other session does not help.
    relabelled = dataclasses.replace(make_request(pool.user, "A", p), session_id="B")
    assert "invalid request signature" in refusal(p, relabelled)


def test_cross_session_responses_are_rejected(pool):
    p = make_participants(pool)[0]
    open_session(p, "A", pool.user, SHARE_A)
    open_session(p, "B", pool.other_user, SHARE_B)
    request_a = make_request(pool.user, "A", p)
    request_b = make_request(pool.other_user, "B", p)
    response_a = t.respond_to_request(p, request_a, now=NOW)
    signer = p.sign_key.public_key()
    assert t.verify_response(response_a, request_b, signer, 1) == "session mismatch"
    # Same session, different request: the nonce binds a response to one request.
    fresh_a = make_request(pool.user, "A", p)
    assert t.verify_response(response_a, fresh_a, signer, 1) == "nonce mismatch"


def test_replayed_request_is_refused(pool, user_key):
    p = make_participants(pool)[0]
    open_session(p, "S", user_key)
    request = make_request(user_key, "S", p)
    t.respond_to_request(p, request, now=NOW)
    assert "replayed request nonce" in refusal(p, request)


def test_nonces_persist_after_the_session_closes(pool, user_key):
    p = make_participants(pool)[0]
    open_session(p, "S", user_key)
    request = make_request(user_key, "S", p)
    t.respond_to_request(p, request, now=NOW)
    del p.sessions["S"]
    assert request.nonce in p.seen_nonces


@pytest.mark.parametrize(
    "delta,accepted",
    [(0, True), (60, True), (-60, True), (60.001, False), (-60.001, False), (3600, False)],
)
def test_timestamp_window_boundaries(pool, user_key, delta, accepted):
    p = make_participants(pool)[0]
    open_session(p, "S", user_key)
    request = make_request(user_key, "S", p, now=NOW)
    if accepted:
        assert t.respond_to_request(p, request, now=NOW + delta).share == SHARE_A
    else:
        assert "outside time window" in refusal(p, request, now=NOW + delta)


def _bad_requests(pool, p, other):
    valid = make_request(pool.user, "A", p)
    return {
        "wrong-requester": (make_request(pool.other_user, "A", p), NOW),
        "unknown-session": (make_request(pool.user, "nope", p), NOW),
        "other-participant": (make_request(pool.user, "A", other), NOW),
        "modified-field": (dataclasses.replace(valid, timestamp=valid.timestamp + 1), NOW),
        "stale": (make_request(pool.user, "A", p), NOW + 61),
    }


@pytest.mark.parametrize(
    "case",
    ["wrong-requester", "unknown-session", "other-participant", "modified-field", "stale"],
)
def test_rejected_requests_do_not_consume_nonces(pool, case):
    p, other = make_participants(pool)[:2]
    open_session(p, "A", pool.user)
    request, now = _bad_requests(pool, p, other)[case]
    before = set(p.seen_nonces)
    refusal(p, request, now=now)
    assert p.seen_nonces == before
    good = make_request(pool.user, "A", p)
    t.respond_to_request(p, good, now=NOW)
    assert p.seen_nonces == before | {good.nonce}


@pytest.mark.parametrize(
    "behaviors,status",
    [
        pytest.param({}, "success", id="success"),
        pytest.param({"entity3": "offline", "entity4": "offline", "entity5": "offline"},
                     "insufficient_shares", id="insufficient"),
        pytest.param({"entity2": "tampered_share"}, "reconstruction_failed", id="tampered"),
    ],
)
def test_sessions_are_closed_after_every_outcome(participants, user_key, fixed_dealing, behaviors, status):
    seen_open = []

    def clock_recording_open_sessions():
        seen_open.append([len(p.sessions) for p in participants])
        return NOW

    result = t.run_transaction(
        participants, user_key, threshold=3, behaviors=behaviors,
        now=clock_recording_open_sessions,
    )
    assert result.status == status
    assert seen_open and all(counts == [1] * 5 for counts in seen_open)
    assert all(not p.sessions for p in participants)


def test_sessions_are_closed_when_the_run_raises(participants, user_key):
    calls = []

    def failing_clock():
        calls.append([len(p.sessions) for p in participants])
        if len(calls) == 3:
            raise RuntimeError("clock failure")
        return NOW

    with pytest.raises(RuntimeError, match="clock failure"):
        t.run_transaction(participants, user_key, threshold=3, now=failing_clock)
    assert calls[-1] == [1] * 5  # sessions were open when the failure struck
    assert all(not p.sessions for p in participants)


def test_partial_grant_installation_failure_removes_only_this_runs_grants(
    participants, user_key, pool, monkeypatch
):
    # Participant 3 already holds a grant under the session ID the run will use,
    # so grant_share refuses it after participants 1 and 2 were already granted.
    # Participant 1 also holds an unrelated grant from another run.
    unrelated = (participants[0], "OTHER-RUN")
    open_session(*unrelated, pool.other_user, SHARE_B)
    open_session(participants[2], "COLLIDE", pool.other_user, SHARE_B)
    preexisting = {
        (p.id, sid): grant for p in participants for sid, grant in p.sessions.items()
    }
    monkeypatch.setattr(t.secrets, "token_hex", lambda nbytes: "COLLIDE")

    with pytest.raises(ValueError, match="already exists"):
        run(participants, user_key)

    after = {(p.id, sid): grant for p in participants for sid, grant in p.sessions.items()}
    assert after == preexisting                      # same grant objects, nothing added or lost
    assert all(after[key] is grant for key, grant in preexisting.items())
    assert participants[0].sessions.keys() == {"OTHER-RUN"}   # this run's grant removed
    assert participants[1].sessions == {}
    assert participants[2].sessions.keys() == {"COLLIDE"}     # not ours: preserved
    assert participants[3].sessions == {} and participants[4].sessions == {}
    assert all(not p.seen_nonces for p in participants)       # no request was ever made


def test_non_value_error_during_grant_installation_also_cleans_up(
    participants, user_key, pool, monkeypatch
):
    open_session(participants[0], "OTHER-RUN", pool.other_user, SHARE_B)
    real = t.grant_share
    calls = []

    def failing_grant(*args):
        calls.append(args[0].id)
        if len(calls) == 3:
            raise RuntimeError("grant failure")
        return real(*args)

    monkeypatch.setattr(t, "grant_share", failing_grant)
    with pytest.raises(RuntimeError, match="grant failure"):
        run(participants, user_key)

    assert calls == ["entity1", "entity2", "entity3"]
    assert participants[0].sessions.keys() == {"OTHER-RUN"}
    assert all(not p.sessions for p in participants[1:])


def test_each_run_uses_a_new_session_and_fresh_nonces(participants, user_key):
    assert run(participants, user_key).status == "success"
    first_nonces = [set(p.seen_nonces) for p in participants]
    assert run(participants, user_key).status == "success"
    for p, before in zip(participants, first_nonces):
        assert len(before) == 1 and len(p.seen_nonces) == 2 and before < p.seen_nonces


# --------------------------------------------------------------------------
# 4. Engineering validation
# --------------------------------------------------------------------------

def test_duplicate_participant_ids_are_rejected(pool, user_key):
    ps = make_participants(pool)
    clash = t.Participant("entity1", pool.enc[4], pool.sign[4])
    with pytest.raises(ValueError, match="duplicate"):
        run(ps[:3] + [clash], user_key)
    assert all(not p.sessions for p in ps)
    with pytest.raises(ValueError, match="duplicate"):
        t.generate_participants(["a", "b", "a"])


@pytest.mark.parametrize("bad_id", ["", None, 7])
def test_invalid_participant_ids_are_rejected(bad_id):
    with pytest.raises(ValueError, match="non-empty strings"):
        t.generate_participants(["ok", bad_id])


@pytest.mark.parametrize(
    "behaviors,message",
    [
        pytest.param({"ghost": "offline"}, "unknown participants", id="unknown-participant"),
        pytest.param({"entity1": "evil"}, "unknown behavior", id="unknown-behavior"),
        pytest.param({"entity1": ""}, "unknown behavior", id="empty-behavior"),
        pytest.param({"entity1": None}, "unknown behavior", id="none-behavior"),
    ],
)
def test_invalid_behavior_configuration_is_rejected(participants, user_key, behaviors, message):
    with pytest.raises(ValueError, match=message):
        run(participants, user_key, behaviors)
    assert all(not p.sessions and not p.seen_nonces for p in participants)


def test_importing_transaction_has_no_side_effects(tmp_path):
    root = Path(__file__).resolve().parent.parent
    code = "import os, logging, transaction; print(sorted(os.listdir('.')), logging.getLogger().handlers)"
    completed = subprocess.run(
        [sys.executable, "-B", "-c", code],
        cwd=tmp_path, capture_output=True, text=True, timeout=60,
        env={**os.environ, "PYTHONPATH": str(root)},
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.strip() == "[] []"  # no files created, no root handlers
    assert completed.stderr == ""


def test_no_secrets_in_console_output_or_logs(participants, user_key, fixed_dealing, caplog, capsys):
    caplog.set_level("INFO", logger="keysplit.transaction")
    shares = shamir.split_secret(FIXED_KEY, threshold=3, num_shares=5)
    behaviors = {"entity1": "bad_signature", "entity2": "offline", "entity3": "tampered_share"}
    result = run(participants, user_key, behaviors)
    print(result)
    captured = capsys.readouterr()
    text = caplog.text + captured.out + captured.err
    assert "status=reconstruction_failed" in caplog.text  # logging really happened
    assert "rejected: offline" in caplog.text
    assert FIXED_KEY.hex() not in text and FIXED_KEY.hex().lstrip("0") not in text
    for share in shares:
        assert share not in text and share.split("-")[1] not in text
    assert not LONG_HEX.search(text)


def test_main_demo_reports_expected_scenarios_without_secrets(pool, monkeypatch, capsys, caplog):
    caplog.set_level("INFO", logger="keysplit.transaction")
    monkeypatch.setattr(t, "setup_logging", lambda: None)
    monkeypatch.setattr(t, "generate_participants", lambda ids, key_size=2048: make_participants(pool))
    monkeypatch.setattr(t, "generate_user_key", lambda key_size=2048: pool.user)
    assert t.main() == 0
    out = capsys.readouterr().out
    assert "status:      success" in out and "key matched: True" in out
    assert "status:      insufficient_shares" in out and "key matched: None" in out
    assert not LONG_HEX.search(out + caplog.text)


def test_main_returns_nonzero_when_a_scenario_misbehaves(pool, monkeypatch, capsys):
    monkeypatch.setattr(t, "setup_logging", lambda: None)
    monkeypatch.setattr(t, "generate_participants", lambda ids, key_size=2048: make_participants(pool))
    monkeypatch.setattr(t, "generate_user_key", lambda key_size=2048: pool.user)
    always_success = t.TransactionResult("success", 3, IDS, {}, True)
    monkeypatch.setattr(t, "run_transaction", lambda *a, **k: always_success)
    assert t.main() == 1  # scenario B should have reported insufficient_shares
    capsys.readouterr()
