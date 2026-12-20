# KNOWN_LIMITATIONS.md — ShorlyNot Framework & App Scope

**SIH 2026 Problem Statement 26141**  
**Classification**: Engineering Trade-Offs, Assumptions & Limitations  

---

## 1. Who Gets Blocked: Attribution-Based Response

- **Principle**: the response touches only what the evidence proves. The identity a request *claims* is never punished, because anyone can type a victim's name.
- **Account quarantine** applies only to an account proven by an ML-DSA-44 signature (for example the real signer behind an impersonated bundle).
- **Source quarantine** applies to the request origin (`source_id`) for unauthenticated events (forgery, replay, parameter tampering).
- **Global scope and S4** require evidence the sender cannot forge (measured QBER on the link) or a streak of three attributed violations. Unauthenticated events are capped at S3 with account scope.
- **Bank UI nuance**: while `skeleton/src/shorlynot_skeleton/pipeline.py` strictly scopes unauthenticated blocks to `source_id`, `bank/app/main.py` treats `lock_scope == "account"` with an empty `quarantined_accounts` list (e.g., after an unattributed `forgery` triggered from the SOC button) as transfer-blocking for the demo portal to preserve its existing `test_bank_transfers_blocked_when_attack_escalates_stage` behavior.
- **Recovery**: the stage decays one level per quiet interval (default 300 s, `SHORLYNOT_DECAY_SECONDS`, 0 disables). Quarantines expire when the stage drops below S2. Manual admin reset still exists.
- **Not implemented**: per-source rate limiting, risk scoring by transaction value, and a human approval flow.
- **Audit**: every stage event is appended to a SHA-256 hash chain (`GET /v1/audit/verify`). Tail truncation is detectable only against an externally anchored head hash. The bank's SQLite ledger (`bank_ledger.db`) is not hash-chained.

---

## 2. Real Circuit Signing vs. $\mathcal{O}(n)$ Statevector Verification

- **Sign Path**: Executes real 3-qubit Bell teleportation circuits on `AerSimulator` per check position to generate authentic Bell syndromes $(m_1, m_2)$.
- **Verify Path**: Uses single-qubit projective Born-rule statevector evaluation under depolarizing noise $p_0$ by default.
- **Circuit Verify Alternative**: Full Qiskit Aer circuit verification (`mode="circuit"`) is selectable and conditioned on the recorded `true_syndrome` with Aer `depolarizing_error` noise so honest signatures pass consistently.
- **Rationale**: Default analytic evaluation guarantees low-latency verification throughput while retaining full circuit semantics.

---

## 3. Two-Party Profile T1 Scope (Alice Signer, Bob Verifier)

- **Current Architecture**: Focuses on point-to-point payer-to-payee transaction authentication using shared Bell pairs and Pauli corrections.
- **Future Scope**: Three-party arbitrated signatures (Profile T2-AQS) with Trent arbiter or optical multiports for transferable non-repudiation.

---

## 4. PQC Layer (Real ML-KEM-768 and ML-DSA-44, Reference Implementations)

- **Wrap key**: HKDF over the BB84 session key and an ML-KEM-768 (FIPS 203) shared secret. The syndrome bits are protected with AES-256-GCM under that hybrid key.
- **Identity**: each registered key has an ML-DSA-44 (FIPS 204) public key. The bundle header is signed, and verification attributes impersonated bundles to the real signer.
- **Caveats**: `kyber-py` and `dilithium-py` are pure-Python reference implementations and are not constant-time. Swap in liboqs for production. The demo keystore keeps signer secret keys inside the verifier process. BB84 itself is simulated in-process.

---

## 5. Hardware Backends (Qiskit Aer Default, IBM Quantum Optional)

- **Default Engine**: High-fidelity local simulation on Qiskit Aer (`backend="sim"`), with PennyLane `default.qubit` engine parity tests (`pennylane>=0.35.0`).
- **IBM Quantum**: Switches to real IBM QPUs only when `IBM_QUANTUM_TOKEN` is present and `qiskit_ibm_runtime` connects. Never fakes IBM hardware output.

---

## 6. Demonstration Authentication & Persistence

- **Demo Auth**: Accounts (`alice`, `bob`, `carol`, `eve`, `ops`) are pre-seeded with demo credentials for clean, repeatable evaluation. User identities and session cookies live in memory and reset on bank restart.
- **Persistence**: Executed transfers and account balances are persisted atomically to SQLite (`bank_ledger.db`, configurable via `BANK_DB_PATH`) so `/home` balances and `/history` stay consistent across bank restarts. The nonce replay cache is SQLite-backed (`shorlynot_nonces.db`, configurable via `SHORLYNOT_NONCE_DB`). Security stages and the audit chain are in memory unless `SHORLYNOT_AUDIT_LOG` is set. Production systems would replace demo auth with hardware-backed KMS/OAuth2.

---

## 7. Pre-Disclosed Demo Credentials & Service Secrets

- **SOC console (`require_soc_auth` in `bank/app/main.py`)**: accepts **only** (1) an active session cookie for a user with `role == "soc"` (seeded account `ops` / `ops123`), or (2) `Authorization: Bearer <SHORLYNOT_SOC_SECRET>` (default demo literal `ops-secret-key-2026`). Legacy documentation references to `ops-token-demo`, `X-Test-Client`, and `SHORLYNOT_DEMO_UNAUTH_SOC` were stale and removed because none of those exist in the codebase.
- **Service-to-service secrets (demo defaults in source)**: `SHORLYNOT_API_KEY` (default `shorlynot-service-secret-key-2026`), `SHORLYNOT_ADMIN_KEY` (default `shorlynot-admin-secret-key-2026`), and `SHORLYNOT_KMS_SECRET` (default `kms-openwrt-auth-token-2026`).
- **Router KMS loopback allowance**: `ShorlyNot-Router-Firmware/src/mock_kms.py` accepts `POST` state changes without a token from `127.0.0.1` / `::1` for local demos and shell tests; remote callers must present `X-KMS-Auth` / `Authorization: Bearer <SHORLYNOT_KMS_SECRET>`.
- **Router Guard & SOC telemetry**: `mock_kms.py` is a simulated QKD KMS HTTP server, not physical optical hardware. When unreachable, `bank/app/services/router_client.py` reports `OFFLINE` (never fabricated `GREEN`), and packet-drop counters are reported as `N/A (not observed)` rather than random increments. The oscilloscope jitter in `bank/static/js/soc.js` is purely cosmetic when online (suppressed when `OFFLINE`).
- **Explicit Disclosure**: All default literals above are intentional hackathon demo mechanisms, not production secrets. Override them with strong random values outside isolated demo environments.
