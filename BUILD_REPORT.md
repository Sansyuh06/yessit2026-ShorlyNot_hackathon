# Build & Acceptance Verification Report

Verification report updated from live test runs on `main` (base commit `28dfeb1` + uncommitted fixes in this workspace; Python 3.12.0 on Windows, Qiskit Aer simulator — no IBM Quantum hardware configured).

| Metric | Result |
|---|---|
| Product Version | 3.0.0 |
| Protocol | ShorlyNot-QDS-T1 (simulated) |
| Detection Engine | Q-STDF (Hoeffding Statistical Bounds, non-ML) |
| Pytest Suite | **98 / 98 PASSED** (0 failed, 0 skipped, 140.96 s) |
| Router Firmware Bash Suite | **7 / 7 files, 43 / 43 assertions PASSED** |
| Attack Walkthrough (`scripts/demo_attacks.py`) | **8 / 8 PASSED** |
| 3-Tier Live Smoke Check (`scripts/smoke_check.py`) | **PASS** (KMS `:18300`, Skeleton `:18301`, Bank `:18381`) |
| Sign Latency (64 Aer Circuits, N=20) | 140.57 ms mean (median 136.59 ms) |
| Verify Latency (Born-rule O(n), N=20) | 2.175 ms mean (median 2.180 ms) |
| Full Pipeline Transfer Latency (N=20) | 206.28 ms mean (median 207.39 ms) |

---

## 1. Component Verification Matrix

| Component | Path | Status | Evidence |
|---|---|---|---|
| Packaging | `skeleton/pyproject.toml` | Verified | `pennylane>=0.35.0` added; `test_pennylane_declared_in_pyproject` |
| QDS-T1 Sign & Verify | `skeleton/src/shorlynot_skeleton/qds/` | Verified | Default analytic + fixed `mode="circuit"` conditioned on `true_syndrome` (`test_real_circuits.py`, `test_skeleton_regressions.py`) |
| PennyLane Engine | `skeleton/src/shorlynot_skeleton/engines/pennylane_engine.py` | Verified | `test_pennylane_engine.py` (5/5 passed) |
| Q-STDF Threshold & Ladder | `skeleton/src/shorlynot_skeleton/detect/` | Verified | `test_detect.py`, `test_roc.py`, `test_skeleton_regressions.py` (`STRICT=0.2523`, `NORMAL=0.2097`, `LENIENT=0.1730`) |
| PQC Hybrid Wrap & Identity | `skeleton/src/shorlynot_skeleton/pqc/` | Verified (ref impls) | `test_pqc_real.py` (ML-KEM-768 + BB84 HKDF + AES-256-GCM; ML-DSA-44) |
| Audit Hash Chain | `skeleton/src/shorlynot_skeleton/audit/chain.py` | Verified | `test_audit_chain.py` (7/7 passed; tail truncation requires anchor) |
| Stage State Machine | `skeleton/src/shorlynot_skeleton/stages/state_machine.py` | Verified | `test_stages.py` (7/7 passed) |
| Bank Portal & Ledger | `bank/app/` | Verified | `test_bank.py`, `test_bank_regressions.py` (persisted balances + atomic rollback + lock concurrency) |
| Router Guard Client & Mock KMS | `bank/app/services/router_client.py`, `ShorlyNot-Router-Firmware/` | Simulated & Verified | `test_router_guard.py`, `test_bank_regressions.py`, `run_tests.sh` (7/7 files, 43/43 assertions) |
| IBM Quantum Backend | `skeleton/src/shorlynot_skeleton/backends/ibm.py` | Not exercised | `IBM_QUANTUM_TOKEN` not configured; reports `unavailable` |

---

## 2. Exact Commands Executed

```powershell
# Pytest (98 passed in 140.96s)
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD = "1"
$env:SHORLYNOT_NO_HARDWARE = "1"
.\.venv\Scripts\python.exe -m pytest -v --tb=short --durations=5

# Router firmware bash suite (7/7 files, 43/43 assertions passed)
& "C:\Program Files\Git\bin\bash.exe" ShorlyNot-Router-Firmware/tests/run_tests.sh

# Scoreboard, attack walkthrough, ROC, PDF, smoke check
.\.venv\Scripts\python.exe scripts/scoreboard.py
.\.venv\Scripts\python.exe scripts/demo_attacks.py
.\.venv\Scripts\python.exe scripts/roc_benchmark.py
.\.venv\Scripts\python.exe scripts/generate_pdf.py
.\.venv\Scripts\python.exe scripts/smoke_check.py http://127.0.0.1:18300 http://127.0.0.1:18301 http://127.0.0.1:18381 --timeout 15
```

---

## 3. Mathematical Reference Values

Computed from `TauCalculator` (`p0=0.02`, `delta=0.01`):

- $n = 32$: $\tau = 0.2882$ ($k_{\max}=9$), $P_{\text{forge}} = 1.003080 \times 10^{-2}$
- $n = 64$: $\tau = 0.2097$ ($k_{\max}=13$), $P_{\text{forge}} = 9.404811 \times 10^{-7}$
- $n = 128$: $\tau = 0.1541$ ($k_{\max}=19$), $P_{\text{forge}} = 7.779172 \times 10^{-17}$

See [docs/CLAIMS_VS_EVIDENCE.md](docs/CLAIMS_VS_EVIDENCE.md) and [docs/KNOWN_LIMITATIONS.md](docs/KNOWN_LIMITATIONS.md) for simulation caveats and unfixed gaps.
