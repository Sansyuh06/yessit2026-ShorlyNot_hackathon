# ShorlyNot

ShorlyNot is a quantum digital signature (QDS) simulation and statistical threat detection framework. It simulates teleportation-assisted quantum digital signatures (ShorlyNot-QDS-T1) using Qiskit Aer, evaluates syndrome consistency against recorded entanglement ground truth, and uses non-ML statistical bounds (Q-STDF) to flag signature tampering in real time.

When verification error rates exceed statistical noise thresholds, the system triggers security stage transitions ($S_0 \to S_4$) that enforce application-level transfer lockouts on an integrated mock banking application.

## Overview

The repository has four parts:

- **`skeleton/`**: Core cryptographic engine and microservice (FastAPI; `:8001` in the 3-process demo launcher, `:8000` standalone). Handles Pauli eigenstate encoding, Bell-state teleportation circuits (Qiskit Aer + PennyLane parity engine), ML-KEM-768 + BB84 HKDF + AES-256-GCM hybrid wrap, ML-DSA-44 identity binding, Hoeffding-bound classification, stage state machine, and hash-chained audit trail.
- **`bank/`**: Mock banking web portal and dark SOC console (FastAPI + Jinja2 + vanilla CSS/JS; `:8081` in the 3-process demo launcher, `:8080` standalone). Persists transaction history and account balances in SQLite (`bank_ledger.db`).
- **`ShorlyNot-Router-Firmware/`**: OpenWrt router-guard daemon (`router_guard.sh`), simulated QKD KMS server (`src/mock_kms.py` on `:8000`), relay helper (`src/fake_relay.py`), and its own bash test suite (`tests/run_tests.sh`).
- **`scripts/` and `docs/`**: Demo launchers, smoke health checks, benchmarks, PDF generator, specifications, and self-assessment docs.

## How It Works

### 1. ShorlyNot-QDS-T1 Protocol
- **Sign Path**: The sender (Alice) encodes message bits into Pauli eigenstates ($Z$ and $X$ bases) and performs Bell-state measurements across message qubits and shared EPR pairs ($|\Phi^+\rangle$). Classical measurement outcomes $(m_1, m_2)$ form the signature syndrome. Circuits run locally on Qiskit Aer (with PennyLane `default.qubit` parity tests and optional IBM Quantum opt-in via `IBM_QUANTUM_TOKEN`).
- **Verify Path**: The verifier (Bob) validates received syndromes against the recorded entanglement session store. By default this uses exact Born-rule projection against statevector expectations; full Aer circuit verification (`mode="circuit"`, conditioned on the recorded `true_syndrome` with depolarizing noise) is also available.

### 2. Threat Detection (Q-STDF)
Instead of opaque machine learning models, threat detection relies on Hoeffding statistical bounds:

$$\tau = p_0 + \sqrt{\frac{\ln(1/\delta)}{2n}}$$

Where $p_0$ is the channel noise floor (default `0.02`), $n$ is check count (default `64`), and $\delta$ is the false-reject budget (`0.01` standard $\to \tau \approx 0.2097$, `0.001` strict $\to \tau \approx 0.2523$, `0.05` lenient $\to \tau \approx 0.1730$). An unentangled forger drives $\hat{p} \to 0.50 > \tau$.

### 3. Identity, PQC and Response Policy
- **Identity**: Every bundle header carries an ML-DSA-44 (FIPS 204) signature via `dilithium-py`.
- **Key wrap**: Syndromes are protected with AES-256-GCM under HKDF(BB84 key, ML-KEM-768 secret via `kyber-py`).
- **Response**: Only cryptographically attributed accounts and attacker sources are quarantined in `skeleton/`. Stages decay over time (`SHORLYNOT_DECAY_SECONDS`), and every stage event enters a SHA-256 hash chain (`GET /v1/audit/verify`).
- **Evidence & caveats**: See [CLAIMS_VS_EVIDENCE.md](docs/CLAIMS_VS_EVIDENCE.md) and [KNOWN_LIMITATIONS.md](docs/KNOWN_LIMITATIONS.md).

## Project Layout

```text
.
├── skeleton/                  # Core QDS engine, Q-STDF detection, PQC, and FastAPI API
├── bank/                      # FastAPI mock banking portal, SOC console, SQLite ledger
├── ShorlyNot-Router-Firmware/ # OpenWrt router_guard.sh, mock_kms.py, bash test suite
├── scripts/                   # run_demo.{sh,bat}, smoke_check.py, scoreboard.py, benchmarks
├── tests/                     # End-to-end fit tests
└── docs/                      # Architecture, model, benchmarks, ROC, claims vs evidence
```

## Quick Start (Recommended 3-Process Demo)

### Prerequisites
- Python `3.11+` (CI tests `3.11` and `3.12`)
- Bash (for `scripts/run_demo.sh` and `ShorlyNot-Router-Firmware/tests/run_tests.sh`; Git Bash works on Windows)

### Installation

Matches `.github/workflows/ci.yml`:

```bash
pip install -r requirements.txt -e skeleton
```

(`bank/requirements.txt` is a strict subset of the root `requirements.txt` for bank-only installs; `pennylane>=0.35.0` is declared directly in `skeleton/pyproject.toml`.)

### Running All 3 Services Together

**Linux / macOS / Git Bash**:
```bash
chmod +x ./scripts/run_demo.sh
./scripts/run_demo.sh
```

**Windows (Command Prompt)**:
```cmd
.\scripts\run_demo.bat
```

The launcher starts:
- **Router Guard QKD KMS (simulated)**: `http://127.0.0.1:8000`
- **Skeleton API (Swagger)**: `http://127.0.0.1:8001/docs`
- **Bank Customer Portal**: `http://127.0.0.1:8081` (demo seed: `alice` / `alice123`, `bob` / `bob123`, `carol` / `carol123`, `eve` / `eve123`)
- **SOC Console**: `http://127.0.0.1:8081/soc` (`ops` / `ops123`)

It sets `SHORLYNOT_REQUIRE_API=1` so the bank refuses silent in-process fallback if the Skeleton API goes down, and verifies all 3 tiers with `scripts/smoke_check.py`.

#### Manual 3-Terminal Startup

```bash
# Terminal 1: Simulated Router QKD KMS (:8000)
python ShorlyNot-Router-Firmware/src/mock_kms.py --port 8000

# Terminal 2: Skeleton Framework API (:8001)
uvicorn shorlynot_skeleton.api.app:app --host 127.0.0.1 --port 8001

# Terminal 3: Mock Bank & SOC (:8081)
# Linux/macOS:
KMS_URL=http://127.0.0.1:8000 SHORLYNOT_API_URL=http://127.0.0.1:8001 SHORLYNOT_REQUIRE_API=1 \
  uvicorn bank.app.main:app --host 127.0.0.1 --port 8081
# Windows PowerShell:
# $env:KMS_URL="http://127.0.0.1:8000"; $env:SHORLYNOT_API_URL="http://127.0.0.1:8001"; $env:SHORLYNOT_REQUIRE_API="1"; python -m uvicorn bank.app.main:app --host 127.0.0.1 --port 8081
```

#### Reduced 2-Process Mode (Router Guard OFFLINE / Inert)

Running only Skeleton on `:8000` and Bank on `:8080` (`python -m bank.app.main`) leaves no KMS serving `/link_status`: Skeleton returns `404` for `/link_status`, so the SOC Router Guard panel honestly reports **`OFFLINE`**. Use the 3-process setup above whenever exercising the router-guard integration. To smoke-check reduced mode explicitly, pass `--allow-no-kms`:

```bash
python scripts/smoke_check.py http://127.0.0.1:8000 http://127.0.0.1:8000 http://127.0.0.1:8080 --allow-no-kms
```

## Environment Variables

| Variable | Default | Purpose |
|---|---|---|
| `SHORLYNOT_API_URL` | `http://127.0.0.1:8000` | Base URL for bank → skeleton API calls (`:8001` in `run_demo`). |
| `SHORLYNOT_REQUIRE_API` | `0` | `1` enforces HTTP calls and fails fast with HTTP `503` when skeleton is down; `0` logs a warning and falls back to the in-process singleton. |
| `SHORLYNOT_API_KEY` | `<demo default in source>` | Shared service secret sent as `X-API-Key` to skeleton API. Override outside demos. |
| `SHORLYNOT_ADMIN_KEY` | `<demo default in source>` | Admin secret for privileged skeleton endpoints. Override outside demos. |
| `SHORLYNOT_SOC_SECRET` | `<demo default in source>` | Bearer secret accepted by `require_soc_auth` on `/soc/*` and `/api/soc/*`. Override outside demos. |
| `SHORLYNOT_KMS_SECRET` | `<demo default in source>` | Token sent as `X-KMS-Auth` for `mock_kms.py` management `POST` routes. Override outside demos. |
| `KMS_URL` | unset (tries `127.0.0.1:8000`, `localhost:8000`, then `192.168.1.2:8000`) | Explicit router KMS base URL polled by `bank/app/services/router_client.py`. |
| `RELAY_PORT` | `8765` | Simulated/OpenWrt relay TCP port shown in firewall templates and guard scripts. |
| `SHORLYNOT_NO_HARDWARE` / `NO_HARDWARE` | unset | Set to `1` to skip SSH probing (`192.168.1.1`) and LAN KMS fallback (`192.168.1.2:8000`). |
| `BANK_DB_PATH` | `bank/bank_ledger.db` | SQLite file storing `ledger_transactions` and `account_balances`. |
| `SHORLYNOT_NONCE_DB` | `shorlynot_nonces.db` | SQLite file backing replay-attack nonce rejection across restarts. |
| `SHORLYNOT_DECAY_SECONDS` | `300` | Quiet interval per security-stage decay step (`0` disables decay). |
| `SHORLYNOT_AUDIT_LOG` | unset (in-memory) | Optional JSONL file path for persisting the hash-chained stage audit log. |
| `IBM_QUANTUM_TOKEN` | unset | Optional IBM Quantum Runtime token. When unset, backend honestly reports `unavailable` and uses Aer simulation. |

## Verification & Test Suites

Two test runners exist:

```bash
# 1. Python suite (skeleton + bank + E2E fit tests)
python -m pytest -v --tb=short
# Tip if global site-packages contain incompatible pytest plugins (e.g. hydra/antlr4):
# PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python -m pytest -v --tb=short

# 2. Router firmware bash suite (run via Git Bash on Windows)
bash ShorlyNot-Router-Firmware/tests/run_tests.sh
```

CI checks and demo scripts:

```bash
python scripts/roc_benchmark.py   # regenerates docs/ROC_ANALYSIS.md, csv, and plots
python scripts/generate_pdf.py    # regenerates docs/ShorlyNot_What_Is_This_Project.pdf
python scripts/demo_attacks.py    # 8-step attack and defence walkthrough
python scripts/scoreboard.py      # theoretical P_forge bounds and live latency measurements
```

## Troubleshooting

- **Port `:8000` collision / Router Guard shows `OFFLINE`**: If Skeleton is bound to `:8000` instead of `:8001`, `GET /link_status` returns `404`. Start `mock_kms.py` on `:8000` and Skeleton on `:8001` (or use `scripts/run_demo.sh` / `scripts/run_demo.bat`), and set `KMS_URL=http://127.0.0.1:8000` and `SHORLYNOT_API_URL=http://127.0.0.1:8001`.
- **Bank silently uses in-process skeleton when API is down**: By default `SHORLYNOT_REQUIRE_API=0` logs a warning and falls back to the in-process pipeline singleton. Set `SHORLYNOT_REQUIRE_API=1` for strict multi-process enforcement (bank UI returns HTTP `503` with an explicit error instead of falling back).
- **Slow tests when no hardware router is present**: Set `SHORLYNOT_NO_HARDWARE=1` (skips SSH probe to `192.168.1.1` and HTTP timeout to `192.168.1.2:8000`).
- **`smoke_check.py` fails on KMS**: `smoke_check.py` exits non-zero when KMS is unreachable unless `--allow-no-kms` is passed.
- **Unrelated `hydra` plugin crash on pytest startup (Windows `--system-site-packages`)**: Run with `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1` or install into an isolated venv without `--system-site-packages`.
- **No IBM Quantum hardware token**: When `IBM_QUANTUM_TOKEN` is unset, `IBMBackend.is_available()` returns `False` and Qiskit Aer runs locally.

## Documentation

- [System Architecture](docs/ARCHITECTURE.md)
- [Mathematical Model](docs/MODEL.md)
- [Security Analysis](docs/SECURITY_ANALYSIS.md)
- [Benchmarks](docs/BENCHMARKS.md)
- [Deployment Guide](docs/DEPLOY.md)
- [Known Limitations](docs/KNOWN_LIMITATIONS.md)
- [Attack-Strength ROC Analysis](docs/ROC_ANALYSIS.md)
- [Claims vs Evidence](docs/CLAIMS_VS_EVIDENCE.md)
