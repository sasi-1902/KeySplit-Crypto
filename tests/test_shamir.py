"""Tests for shamir.py.

Corruption and attack tests use fixed polynomial coefficients (via a patched
secrets.randbelow) so that every outcome is deterministic.
"""

import itertools

import pytest

import shamir
from shamir import PRIME, reconstruct_secret, split_secret

Y_LEN = 131


# --------------------------------------------------------------------------
# Helpers and fixtures
# --------------------------------------------------------------------------

def make_share(index: int, y: int) -> str:
    return f"{index}-{y:0{Y_LEN}x}"


def split_parts(share: str) -> tuple[int, int]:
    idx, y = share.split("-")
    return int(idx), int(y, 16)


@pytest.fixture
def fix_coefficients(monkeypatch):
    """Return install(values): make split_secret draw `values` as its random
    coefficients, in order. The list of randbelow() arguments is returned."""

    def install(values):
        it = iter(values)
        calls = []

        def fake_randbelow(n):
            calls.append(n)
            return next(it)

        monkeypatch.setattr(shamir.secrets, "randbelow", fake_randbelow)
        return calls

    return install


SECRET = bytes.fromhex("0000" + "ab" * 30)  # leading zero bytes
SECRET_INT = int.from_bytes(SECRET, "big")
C1 = PRIME // 3
C2 = PRIME // 5


@pytest.fixture
def det_shares(fix_coefficients):
    """Deterministic 3-of-5 sharing of SECRET with polynomial SECRET + C1*x + C2*x^2."""
    fix_coefficients([C1, C2])
    return split_secret(SECRET, threshold=3, num_shares=5)


def lagrange_weight_at_zero(index: int, indices: list[int]) -> int:
    """Independent computation of the Lagrange weight of `index` at x = 0."""
    num = den = 1
    for m in indices:
        if m != index:
            num = num * (-m) % PRIME
            den = den * (index - m) % PRIME
    return num * pow(den, -1, PRIME) % PRIME


# --------------------------------------------------------------------------
# 1. Correctness
# --------------------------------------------------------------------------

def test_every_3_of_5_combination_reconstructs():
    secret = bytes(range(32))
    shares = split_secret(secret, threshold=3, num_shares=5)
    combos = list(itertools.combinations(shares, 3))
    assert len(combos) == 10
    for combo in combos:
        assert reconstruct_secret(list(combo), threshold=3) == secret


def test_share_order_does_not_matter_and_input_is_not_mutated():
    secret = bytes(range(32))
    shares = split_secret(secret, threshold=3, num_shares=5)
    picked = [shares[4], shares[0], shares[2]]
    original = list(picked)
    assert reconstruct_secret(picked, threshold=3) == secret
    assert picked == original


def test_tuple_of_shares_is_accepted():
    shares = split_secret(SECRET, threshold=2, num_shares=3)
    assert reconstruct_secret(tuple(shares[:2]), threshold=2) == SECRET


@pytest.mark.parametrize("count", [4, 5])
def test_surplus_shares_reconstruct(count):
    shares = split_secret(SECRET, threshold=3, num_shares=5)
    assert reconstruct_secret(shares[-count:], threshold=3) == SECRET


@pytest.mark.parametrize(
    "secret",
    [
        pytest.param(bytes(32), id="all-zero"),
        pytest.param(bytes(31) + b"\x01", id="one"),
        pytest.param(b"\x00" + bytes(range(1, 32)), id="one-leading-zero-byte"),
        pytest.param(bytes(16) + b"\xff" * 16, id="sixteen-leading-zero-bytes"),
        pytest.param(b"\x80" + bytes(31), id="only-top-bit"),
        pytest.param(b"\xff" * 32, id="maximum-256-bit"),
    ],
)
def test_edge_case_secrets_round_trip_with_32_bytes(secret):
    shares = split_secret(secret, threshold=3, num_shares=5)
    result = reconstruct_secret(shares[1:4], threshold=3)
    assert result == secret
    assert len(result) == 32


@pytest.mark.parametrize(
    "threshold,num_shares",
    [(2, 2), (2, 3), (3, 5), (5, 5), (7, 12), (2, 255), (255, 255)],
)
def test_threshold_configurations(threshold, num_shares):
    secret = bytes.fromhex("00" + "5a" * 31)
    shares = split_secret(secret, threshold=threshold, num_shares=num_shares)
    assert len(shares) == num_shares
    assert reconstruct_secret(shares[:threshold], threshold=threshold) == secret
    assert reconstruct_secret(shares[-threshold:], threshold=threshold) == secret


def test_share_format_is_canonical():
    shares = split_secret(SECRET, threshold=3, num_shares=12)
    assert [int(s.split("-")[0]) for s in shares] == list(range(1, 13))
    for s in shares:
        idx, y = s.split("-")
        assert idx == str(int(idx))
        assert len(y) == Y_LEN
        assert y == y.lower()
        assert int(y, 16) < PRIME


def test_different_coefficients_give_different_shares_for_same_secret(fix_coefficients):
    fix_coefficients([C1, C2])
    first = split_secret(SECRET, threshold=3, num_shares=5)
    fix_coefficients([C1 + 1, C2 + 1])
    second = split_secret(SECRET, threshold=3, num_shares=5)

    # Every share depends on the random coefficients ...
    assert all(a != b for a, b in zip(first, second))
    # ... yet both sharings recover the same secret.
    assert reconstruct_secret(first[:3], threshold=3) == SECRET
    assert reconstruct_secret(second[:3], threshold=3) == SECRET


def test_split_draws_threshold_minus_one_coefficients_bounded_by_prime(fix_coefficients):
    # Checks the number of random draws and the bound passed to the sampler
    # (randbelow(PRIME)); it does not test the sampler's statistical uniformity.
    calls = fix_coefficients([1, 2, 3, 4])
    split_secret(SECRET, threshold=5, num_shares=5)
    assert calls == [PRIME] * 4


def test_known_polynomial_degree_two(det_shares):
    # f(x) = SECRET + C1*x + C2*x^2 (mod PRIME), evaluated independently here.
    for i, share in enumerate(det_shares, start=1):
        expected = (SECRET_INT + C1 * i + C2 * i * i) % PRIME
        assert share == make_share(i, expected)


def test_known_polynomial_degree_one(fix_coefficients):
    fix_coefficients([PRIME - 1])  # f(x) = SECRET - x  (mod PRIME)
    shares = split_secret(SECRET, threshold=2, num_shares=4)
    for i, share in enumerate(shares, start=1):
        assert share == make_share(i, (SECRET_INT - i) % PRIME)


def test_known_shares_reconstruct_to_known_secret():
    # Shares built by hand from f(x) = SECRET + C1*x + C2*x^2, not by split_secret.
    shares = [make_share(i, (SECRET_INT + C1 * i + C2 * i * i) % PRIME) for i in (2, 4, 5)]
    assert reconstruct_secret(shares, threshold=3) == SECRET


@pytest.mark.parametrize(
    "coefficients",
    [
        pytest.param([C1, 0], id="leading-coefficient-zero"),
        pytest.param([0, 0], id="constant-polynomial"),
    ],
)
def test_zero_highest_coefficient_still_reconstructs(fix_coefficients, coefficients):
    # With a zero top coefficient the polynomial has degree below threshold - 1
    # (probability 1/p for random coefficients); reconstruction must still work.
    c1, c2 = coefficients
    fix_coefficients(coefficients)
    shares = split_secret(SECRET, threshold=3, num_shares=5)
    for i, share in enumerate(shares, start=1):
        assert share == make_share(i, (SECRET_INT + c1 * i + c2 * i * i) % PRIME)
    for combo in itertools.combinations(shares, 3):
        assert reconstruct_secret(list(combo), threshold=3) == SECRET
    assert reconstruct_secret(shares, threshold=3) == SECRET  # extras stay consistent


@pytest.mark.parametrize(
    "secret_int,expected",
    [
        (2**256 - 1, b"\xff" * 32),  # largest valid secret is accepted
        (0, bytes(32)),
    ],
)
def test_range_boundary_accepts_valid_secrets(secret_int, expected):
    c1 = 12345
    shares = [make_share(i, (secret_int + c1 * i) % PRIME) for i in (1, 2)]
    assert reconstruct_secret(shares, threshold=2) == expected


@pytest.mark.parametrize("secret_int", [2**256, 2**256 + 1, PRIME - 1])
def test_range_check_rejects_values_of_256_bits_or_more(secret_int):
    c1 = 12345
    shares = [make_share(i, (secret_int + c1 * i) % PRIME) for i in (1, 2)]
    with pytest.raises(ValueError, match="valid 32-byte secret"):
        reconstruct_secret(shares, threshold=2)


# --------------------------------------------------------------------------
# 2. Input validation
# --------------------------------------------------------------------------

@pytest.mark.parametrize("threshold", [1, 0, -1, 256, 10**6])
def test_split_rejects_out_of_range_threshold(threshold):
    with pytest.raises(ValueError, match="threshold"):
        split_secret(SECRET, threshold=threshold, num_shares=255)


@pytest.mark.parametrize("num_shares", [2, 0, -5, 256, 10**6])
def test_split_rejects_out_of_range_num_shares(num_shares):
    with pytest.raises(ValueError, match="num_shares"):
        split_secret(SECRET, threshold=3, num_shares=num_shares)


@pytest.mark.parametrize("bad", ["3", 3.0, None, True, False, [3], b"3"])
def test_split_rejects_non_int_threshold(bad):
    with pytest.raises(TypeError, match="threshold"):
        split_secret(SECRET, threshold=bad, num_shares=5)


@pytest.mark.parametrize("bad", ["5", 5.0, None, True, [5]])
def test_split_rejects_non_int_num_shares(bad):
    with pytest.raises(TypeError, match="num_shares"):
        split_secret(SECRET, threshold=2, num_shares=bad)


@pytest.mark.parametrize("length", [0, 1, 31, 33, 64])
def test_split_rejects_wrong_secret_length(length):
    with pytest.raises(ValueError, match="32 bytes"):
        split_secret(bytes(length), threshold=3, num_shares=5)


@pytest.mark.parametrize(
    "bad",
    [SECRET.hex(), bytearray(SECRET), memoryview(SECRET), 123, None, list(SECRET)],
    ids=["str", "bytearray", "memoryview", "int", "None", "list"],
)
def test_split_rejects_non_bytes_secret(bad):
    with pytest.raises(TypeError, match="secret"):
        split_secret(bad, threshold=3, num_shares=5)


def test_split_arguments_are_keyword_only():
    with pytest.raises(TypeError):
        split_secret(SECRET, 3, 5)  # type: ignore[misc]


def test_reconstruct_threshold_is_required_keyword_only(det_shares):
    with pytest.raises(TypeError):
        reconstruct_secret(det_shares[:3])  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        reconstruct_secret(det_shares[:3], 3)  # type: ignore[misc]


@pytest.mark.parametrize("threshold", [1, 0, -1, 256])
def test_reconstruct_rejects_out_of_range_threshold(det_shares, threshold):
    with pytest.raises(ValueError, match="threshold"):
        reconstruct_secret(det_shares, threshold=threshold)


@pytest.mark.parametrize("bad", ["3", 3.0, None, True])
def test_reconstruct_rejects_non_int_threshold(det_shares, bad):
    with pytest.raises(TypeError, match="threshold"):
        reconstruct_secret(det_shares, threshold=bad)


@pytest.mark.parametrize(
    "bad",
    ["1-" + "0" * Y_LEN, b"1-abc", None, 42, {"1-" + "0" * Y_LEN}, iter([])],
    ids=["bare-str", "bare-bytes", "None", "int", "set", "iterator"],
)
def test_reconstruct_rejects_non_sequence_shares(bad):
    with pytest.raises(TypeError, match="sequence"):
        reconstruct_secret(bad, threshold=2)


@pytest.mark.parametrize("bad_item", [1, None, b"1-ab", ["1", "ab"], 1.5])
def test_reconstruct_rejects_non_str_share_items(det_shares, bad_item):
    with pytest.raises(TypeError, match="share must be str"):
        reconstruct_secret([det_shares[0], det_shares[1], bad_item], threshold=3)


@pytest.mark.parametrize("count", [0, 1, 2])
def test_reconstruct_rejects_insufficient_shares(det_shares, count):
    with pytest.raises(ValueError, match="insufficient shares"):
        reconstruct_secret(det_shares[:count], threshold=3)


def test_reconstruct_rejects_threshold_above_share_count(det_shares):
    with pytest.raises(ValueError, match="insufficient shares"):
        reconstruct_secret(det_shares, threshold=6)


def test_duplicate_identical_share_is_not_counted_twice(det_shares):
    a, b, _ = det_shares[:3]
    with pytest.raises(ValueError, match="duplicate"):
        reconstruct_secret([a, a, b], threshold=3)


def test_duplicate_index_with_different_values_is_rejected(det_shares):
    idx, y = split_parts(det_shares[0])
    conflicting = make_share(idx, (y + 1) % PRIME)
    with pytest.raises(ValueError, match="duplicate"):
        reconstruct_secret([det_shares[0], conflicting, det_shares[1]], threshold=3)


def test_duplicates_are_rejected_even_when_enough_unique_shares_exist(det_shares):
    with pytest.raises(ValueError, match="duplicate"):
        reconstruct_secret(det_shares[:3] + [det_shares[0]], threshold=3)


VALID_Y = "0" * Y_LEN


@pytest.mark.parametrize(
    "bad_share",
    [
        pytest.param("", id="empty"),
        pytest.param("1", id="no-dash"),
        pytest.param("1" + VALID_Y, id="no-dash-with-y"),
        pytest.param("-" + VALID_Y, id="empty-index"),
        pytest.param("1-", id="empty-y"),
        pytest.param("1-2-" + VALID_Y, id="three-parts"),
        pytest.param("-1-" + VALID_Y, id="negative-index"),
        pytest.param("+1-" + VALID_Y, id="plus-sign-index"),
        pytest.param(" 1-" + VALID_Y, id="leading-space-index"),
        pytest.param("1 -" + VALID_Y, id="trailing-space-index"),
        pytest.param("1_0-" + VALID_Y, id="underscore-index"),
        pytest.param("1.0-" + VALID_Y, id="decimal-point-index"),
        pytest.param("0x1-" + VALID_Y, id="hex-index"),
        pytest.param("١-" + VALID_Y, id="arabic-indic-digit-index"),
        pytest.param("１-" + VALID_Y, id="fullwidth-digit-index"),
        pytest.param("01-" + VALID_Y, id="leading-zero-index"),
        pytest.param("00-" + VALID_Y, id="double-zero-index"),
        pytest.param("1-" + "0" * (Y_LEN - 1), id="y-too-short"),
        pytest.param("1-" + "0" * (Y_LEN + 1), id="y-too-long"),
        pytest.param("1-" + "A" * Y_LEN, id="y-uppercase"),
        pytest.param("1-" + "g" * Y_LEN, id="y-non-hex"),
        pytest.param("1-0x" + "0" * (Y_LEN - 2), id="y-0x-prefix"),
        pytest.param("1-" + "0" * (Y_LEN - 1) + " ", id="y-trailing-space"),
        pytest.param("1-" + "0" * (Y_LEN - 1) + "\n", id="y-trailing-newline"),
        pytest.param("1-" + "０" * Y_LEN, id="y-fullwidth-digits"),
    ],
)
def test_malformed_shares_are_rejected(det_shares, bad_share):
    with pytest.raises(ValueError, match="malformed"):
        reconstruct_secret([bad_share, det_shares[1], det_shares[2]], threshold=3)


@pytest.mark.parametrize("index", ["0", "256", "999", "1000", "0001", "9" * 5000])
def test_zero_and_oversized_indices_are_rejected(det_shares, index):
    bad = f"{index}-{VALID_Y}"
    with pytest.raises(ValueError):
        reconstruct_secret([bad, det_shares[1], det_shares[2]], threshold=3)


def test_zero_index_is_rejected_with_index_message(det_shares):
    with pytest.raises(ValueError, match="canonical decimal"):
        reconstruct_secret([f"0-{VALID_Y}", det_shares[1], det_shares[2]], threshold=3)


def test_index_255_is_the_largest_accepted_index():
    shares = split_secret(SECRET, threshold=2, num_shares=255)
    assert shares[-1].startswith("255-")
    assert reconstruct_secret([shares[0], shares[-1]], threshold=2) == SECRET


@pytest.mark.parametrize("y", [PRIME, PRIME + 1, 2**521, 16**Y_LEN - 1])
def test_out_of_field_values_are_rejected(det_shares, y):
    bad = make_share(1, y)
    assert len(bad.split("-")[1]) == Y_LEN
    with pytest.raises(ValueError, match="outside the field"):
        reconstruct_secret([bad, det_shares[1], det_shares[2]], threshold=3)


def test_largest_field_element_passes_parsing(det_shares):
    # PRIME - 1 is a valid field element, so the failure must come from the
    # range check of the recovered value, not from share parsing.
    bad = make_share(1, PRIME - 1)
    with pytest.raises(ValueError, match="valid 32-byte secret"):
        reconstruct_secret([bad, det_shares[1], det_shares[2]], threshold=3)


# --------------------------------------------------------------------------
# 3. Security limitations
# --------------------------------------------------------------------------

@pytest.mark.parametrize("delta", [1, 7, PRIME - 1], ids=["plus-1", "plus-7", "minus-1"])
@pytest.mark.parametrize("victim", [3, 4], ids=["first-extra", "second-extra"])
def test_inconsistent_extra_share_is_detected(det_shares, victim, delta):
    # Documented behaviour: surplus shares must all be consistent, so one bad
    # extra share causes rejection although the first `threshold` are valid.
    assert reconstruct_secret(det_shares[:3], threshold=3) == SECRET
    idx, y = split_parts(det_shares[victim])
    forged = det_shares[:victim] + [make_share(idx, (y + delta) % PRIME)]
    with pytest.raises(ValueError, match="inconsistent"):
        reconstruct_secret(forged, threshold=3)


def test_tampered_base_share_is_rejected_by_range_check_for_this_input(det_shares):
    # Adding 2**300 to a base share moves the recovered value by weight * 2**300,
    # which for the indices used here lies far above 2**256. This documents a
    # deterministic example, not a general integrity guarantee.
    idx, y = split_parts(det_shares[0])
    tampered = [make_share(idx, (y + 2**300) % PRIME)] + det_shares[1:3]
    with pytest.raises(ValueError, match="valid 32-byte secret"):
        reconstruct_secret(tampered, threshold=3)


def test_lowering_threshold_does_not_recover_the_secret(det_shares):
    # With fixed coefficients the result is deterministic: an interpolated line
    # through two points of a degree-2 polynomial misses the secret.
    with pytest.raises(ValueError, match="valid 32-byte secret"):
        reconstruct_secret(det_shares[:2], threshold=2)


@pytest.mark.parametrize("victim", [0, 1, 2])
@pytest.mark.parametrize("shift", [1, -1, 1000])
def test_deliberate_modification_yields_wrong_but_structurally_valid_secret(
    det_shares, victim, shift
):
    # An adversary who knows the share indices in use can add
    # delta = shift / weight to one share, shifting the recovered secret by
    # exactly `shift`. Every structural check still passes: this is why the
    # module provides no cryptographic integrity.
    chosen = det_shares[:3]
    indices = [split_parts(s)[0] for s in chosen]
    idx, y = split_parts(chosen[victim])
    weight = lagrange_weight_at_zero(idx, indices)
    delta = shift * pow(weight, -1, PRIME) % PRIME

    forged = list(chosen)
    forged[victim] = make_share(idx, (y + delta) % PRIME)
    assert forged[victim] != chosen[victim]

    result = reconstruct_secret(forged, threshold=3)  # no exception
    assert len(result) == 32
    assert result != SECRET
    assert int.from_bytes(result, "big") == SECRET_INT + shift


def test_forged_shares_with_surplus_are_detected_only_if_inconsistent(det_shares):
    # The extra-share check is a consistency check, not authentication: if the
    # adversary also controls every share used, a consistent forgery passes.
    # Here a single modified base share conflicts with the untouched extras.
    chosen = det_shares[:4]
    indices = [split_parts(s)[0] for s in chosen[:3]]
    idx, y = split_parts(chosen[0])
    delta = pow(lagrange_weight_at_zero(idx, indices), -1, PRIME)
    forged = [make_share(idx, (y + delta) % PRIME)] + chosen[1:]
    with pytest.raises(ValueError, match="inconsistent"):
        reconstruct_secret(forged, threshold=3)
