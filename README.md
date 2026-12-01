# KeySplit — Threshold Cryptographic Key Sharing

Shamir's Secret Sharing (SSS) is a threshold cryptographic scheme that divides a secret into multiple shares. Any authorized threshold of shares can reconstruct the secret, while fewer shares reveal no information about it under the mathematical assumptions of the scheme.

KeySplit is an academic implementation of SSS in Python, integrated with RSA-based share distribution and authenticated retrieval in a single-process simulation.

## Objectives

- Implement secret splitting and reconstruction using finite-field arithmetic and Lagrange interpolation.
- Explore threshold-based key distribution and authenticated share retrieval.
- Evaluate reconstruction under participant unavailability, invalid signatures and modified shares.

## Shamir's Secret Sharing

```mermaid
flowchart LR
    A["🔑 Secret"] --> B["Split: 3-of-5"]
    B --> P1["👤 Share 1"]
    B --> P2["👤 Share 2"]
    B --> P3["👤 Share 3"]
    B --> P4["👤 Share 4"]
    B --> P5["👤 Share 5"]
    P1 --> R["Reconstruct: any 3 shares"]
    P3 --> R
    P5 --> R
    R --> S["🔑 Recovered secret"]
```

### Polynomial and shares

For a threshold `k` and `n` participants, the secret `s` is embedded as the constant term of a random polynomial over the prime field $\mathbb{F}_p$:

$$
f(x)=s+\sum_{j=1}^{k-1}a_jx^j\pmod p
$$

KeySplit uses the Mersenne prime $p=2^{521}-1$ and a 256-bit secret. The coefficients $a_j$ are independently sampled uniformly from the field. Each share is a point $(i,f(i))$, where $i\in\{1,\ldots,n\}$ and $2\leq k\leq n\leq255$.

The secret is reconstructed from `k` distinct shares using Lagrange interpolation at $x=0$:

$$
s=f(0)=\sum_{i=1}^{k}y_i\prod_{j\ne i}\frac{-x_j}{x_i-x_j}\pmod p
$$

All divisions are modular inverses in the prime field. Shares are encoded as a decimal index followed by a hyphen and a fixed-width, 131-character hexadecimal field value. Additional shares, when supplied, are checked for consistency with the reconstructed polynomial.

## KeySplit architecture

```mermaid
flowchart TD
    A[Requester]
    B[Key generation and distribution]

    subgraph C["Simulated participants"]
        T1[Entity 1]
        T2[Entity 2]
        T3[Entity 3]
        T4[Entity 4]
        T5[Entity 5]
    end

    A -->|Signed requests| C
    B -->|Encrypted shares| C
    C --> D[Authenticated share retrieval]
    D --> E[Key reconstruction]
    E --> F[Transaction result]
```

### Cryptographic primitives

| Primitive | Role | Implementation |
| --- | --- | --- |
| Shamir's Secret Sharing | Threshold splitting and reconstruction | Custom Python finite-field arithmetic |
| Cryptographically secure randomness | Secret, polynomial coefficients, session IDs and nonces | Python `secrets` |
| RSA-2048 | Separate participant encryption and signing keys; requester signing key | PyCA `cryptography` |
| RSA-OAEP with SHA-256 | Encrypt and decrypt distributed shares | PyCA `cryptography` |
| RSA-PSS with SHA-256 | Sign and verify requests and responses | PyCA `cryptography` |
| Constant-time byte comparison | Compare reconstructed and original keys | Python `hmac.compare_digest` |

Session-specific grants bind each encrypted share to an authorized requester public key. Signed messages include session and participant identifiers and a request nonce; requests also include a timestamp. These checks support authentication and replay rejection within the simulation.

## Setup and execution

**Prerequisites:** Python 3.13.3 (tested), pip and Git if cloning the repository.

From the project root, create and activate a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

On Windows, activate using `.venv\Scripts\Activate.ps1` in PowerShell instead.

Run the demonstration:

```bash
python transaction.py
```

### Execution workflow

```mermaid
flowchart LR
    A["1. Generate keys"] --> B["2. Split secret"]
    B --> C["3. Encrypt and assign shares"]
    C --> D["4. Request and authenticate"]
    D --> E["5. Decrypt and sign responses"]
    E --> F["6. Verify responses and close grants"]
    F --> G{"7. Enough accepted shares?"}
    G -->|Yes| H["8. Reconstruct and validate key"]
    G -->|No| I["Insufficient shares"]
    H --> J["9. Report success or failure"]
    I --> J
```

The demonstration uses five participants and a threshold of three. It runs two scenarios: all participants available (successful recovery) and three participants offline (insufficient shares). Outcomes and participant rejection reasons are recorded in `transactions.log` without intentionally logging secret keys or share values.

## Tests performed

- Mathematical correctness and threshold reconstruction tests.
- Share encoding, input validation and boundary tests.
- Cryptographic encryption, decryption and signature verification tests.
- Protocol integration, session isolation and replay protection tests.
- Fault injection and reconstruction failure tests.
- Exception handling, import safety and sensitive-output regression tests.

To run the test suite:

```bash
python -m pip install -r requirements-dev.txt
python -m pytest tests/ -q
```

## Scope and Limitations

KeySplit is an academic, single-process simulation of threshold-based cryptographic key sharing. Its current scope is limited by the following:

- **Formal verification:** Protocol correctness and security properties have not been formally verified.
- **Verifiable Secret Sharing (VSS):** Share authenticity and malicious-share identification are not established.
- **Fault tolerance and liveness:** Distributed execution, network partitions and recovery guarantees remain unevaluated.
- **Performance evaluation:** Discrete event simulation, network emulation and systematic latency and throughput benchmarking remain outside the current scope.
- **Implementation security:** Side-channel resistance, secure memory management and persistent replay protection have not been established.

## Ongoing work

- Refinement of protocol architecture and system modelling.
- Performance and resilience evaluation under varying workloads.
- Exploration of stronger share validation and security mechanisms.
- Improvements to experimentation, visualization and usability.

## Maintainer

Originally developed as an undergraduate group project and subsequently refactored and independently maintained.

**Sasi Deepika Eluri**
- [GitHub](https://github.com/sasi-1902)
- [LinkedIn](https://www.linkedin.com/in/sasi-deepika-eluri/)
- Email: [esasideepika@gmail.com](mailto:esasideepika@gmail.com)

## License

See [LICENSE](LICENSE).


