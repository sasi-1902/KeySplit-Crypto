# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project state

KeySplit is an academic proof-of-concept: Shamir's Secret Sharing over a 32-byte transaction key, RSA-OAEP share encryption, and RSA-PSS signed share responses, simulated in a single process. Work proceeds on branch `dev/refactor` (baseline commit `1ef7318`, tag `baseline-revising`). `README.md` is stale (it mentions `main.py`, `pycryptodome`, OTP, a CLI) and is scheduled for a later rewrite; trust the code, not the README.

Removed legacy code (user registration with pickle and unsalted SHA-256, `secretsharing`-based splitting, `secure_wipe`, persistent PEM key generation) is recoverable from the baseline commit. Do not reintroduce it without a redesign.

## Commands

Python 3.10+ (tested on 3.13). No build step.

```bash
python -m pip install --only-binary=:all: -r requirements-dev.txt   # runtime: requirements.txt (cryptography only)
python -m pytest tests/                                             # run from repo root
python -m pytest tests/test_transaction.py -k replay                # single test / keyword
python -m pyflakes *.py tests/*.py
python transaction.py                                               # runs the two demo scenarios; exit 0 if both behave as expected
```

Run tests as `python -m pytest tests/` from the repo root; `import shamir` and `import transaction` rely on the root being on `sys.path`. `python transaction.py` writes `transactions.log` to the current directory (git-ignored).

## Architecture

- **`shamir.py`** is the cryptographic core and must stay independent of RSA, logging and files. It works over GF(2^521 − 1) with a fixed 32-byte `bytes` secret. API: `split_secret(secret, *, threshold, num_shares)` and `reconstruct_secret(shares, *, threshold)`. The caller supplies the threshold; shares do not embed it. Share format is `"<index>-<y>"`: canonical decimal index 1..255 and exactly 131 lowercase hex digits. Reconstruction interpolates from the `threshold` lowest-index shares, requires any surplus shares to lie on the same polynomial, and rejects recovered values ≥ 2^256.
- **`transaction.py`** simulates dealer, participants and requester in one process. Flow: `run_transaction` deals a fresh key, encrypts one share per participant (OAEP-SHA256), installs a per-session `ShareGrant` (ciphertext plus authorised requester public key) in each `Participant.sessions`, sends signed `ShareRequest`s, and each participant verifies the request against its own grant (never against request-supplied data), checks the timestamp window and nonce, and returns a PSS-signed `ShareResponse`. The dealer accepts authenticated responses and calls `reconstruct_secret`. Grants are removed in a `finally` block, only for grants this run installed. Participants have separate encryption and signing keys; all keys are ephemeral RSA-2048. Fault behaviours `offline`, `bad_signature` and `tampered_share` are simulated per participant.
- **`logging_utils.setup_logging`** is called only from `main()`; `transaction.py` logs through `logging.getLogger("keysplit.transaction")`. Logs and console output must never contain keys, shares, ciphertexts or signatures.

## Security semantics (do not blur these)

- **Authenticated response**: signature valid for this session, participant and nonce. **Structurally valid share**: parses and is consistent under `shamir.py`. **Authentic share**: equals the dealt share; **not provided**. A participant can sign a wrong share, and a crafted modification can yield a wrong but valid-looking secret (tests demonstrate this deliberately). Never describe `shamir.py` or `transaction.py` as providing share integrity.
- Known simulation limits: single process (dealer sees all keys and plaintext shares), `seen_nonces` is never pruned, one bad signed share among surplus shares makes reconstruction fail, Python cannot wipe secrets from memory, and there is no user management.

## Tests

Randomness is made deterministic by monkeypatching `shamir.secrets.randbelow` and `transaction.generate_transaction_key` (see the `fix_coefficients` and `fixed_dealing` fixtures); keep corruption tests deterministic the same way. RSA keys are generated once per module in `tests/test_transaction.py` and each test builds fresh `Participant` objects so sessions and nonces do not leak between tests.

## Constraints

- Private keys and pickles from the original project were treated as compromised and moved outside the repo (`~/keysplit-compromised-keys/`). Never reuse them; `.gitignore` excludes `*.pem`, `*.key`, `*.pkl`, `*.bin`, `*.log` and similar. Tests and demos use ephemeral keys only.
- The user drives the work in explicit phases and reviews each before the next. Do not commit or push unless asked, and do not widen scope beyond the requested phase.
