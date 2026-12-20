"""Regression tests covering bank persistence, rollback, concurrency, strict API errors, router KMS, and docs."""

import concurrent.futures
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import time
from unittest.mock import MagicMock, patch

import httpx
import pytest
from fastapi.testclient import TestClient

from bank.app import main as bank_main
from bank.app.auth import BankAuthManager
from bank.app.ledger import BankLedger
from bank.app.services.router_client import RouterGuardClient
from bank.app.services.skeleton_client import SkeletonServiceClient
from scripts import smoke_check

ROOT = Path(__file__).resolve().parents[2]
OPS_AUTH = {"Authorization": "Bearer ops-secret-key-2026"}


@pytest.fixture(autouse=True)
def _isolate_bank(monkeypatch):
    monkeypatch.setenv("SHORLYNOT_NO_HARDWARE", "1")
    orig_client = bank_main.skeleton_client
    orig_kms_url = bank_main.router_client.active_kms_url
    bank_main.auth_mgr.reset_users()
    bank_main.ledger.clear()
    orig_client.reset_stages()
    bank_main.router_client._manual_override = False
    yield
    bank_main.skeleton_client = orig_client
    bank_main.router_client.active_kms_url = orig_kms_url
    bank_main.auth_mgr.reset_users()
    bank_main.ledger.clear()
    orig_client.reset_stages()
    bank_main.router_client._manual_override = False


def test_balance_and_ledger_survive_bank_restart(tmp_path):
    db_file = str(tmp_path / "restart_bank.db")
    ledger1 = BankLedger(db_path=db_file)
    auth1 = BankAuthManager(ledger=ledger1)

    alice_bal = auth1.users["alice"].balance - 3500.0
    bob_bal = auth1.users["bob"].balance + 3500.0
    ledger1.commit_transfer(
        tx_id="tx-restart-1",
        from_user="alice",
        to_user="bob",
        amount=3500.0,
        from_balance=alice_bal,
        to_balance=bob_bal,
        mismatch_rate=0.01,
        tau=0.2097,
        threat_label="OK",
        stage_s=0,
        details="Restart persistence test",
    )

    # Simulate bank process restart by creating brand-new instances against the same SQLite file
    ledger2 = BankLedger(db_path=db_file)
    auth2 = BankAuthManager(ledger=ledger2)
    assert auth2.users["alice"].balance == 46500.0
    assert auth2.users["bob"].balance == 23500.0
    hist = ledger2.get_user_history("alice")
    assert len(hist) == 1 and hist[0].tx_id == "tx-restart-1"


def test_ledger_failure_rolls_back_in_memory_balances(monkeypatch):
    client = TestClient(bank_main.app)
    r = client.post("/login", data={"username": "alice", "password": "alice123"}, follow_redirects=False)
    assert r.status_code == 303

    def _fail_commit(**kwargs):
        raise sqlite3.OperationalError("simulated disk full")

    monkeypatch.setattr(bank_main.ledger, "commit_transfer", _fail_commit)
    tx_resp = client.post("/transfer", data={"to_user": "bob", "amount": "2000"})
    assert tx_resp.status_code == 500
    assert "rolled back" in tx_resp.text.lower()
    assert bank_main.auth_mgr.users["alice"].balance == 50000.0
    assert bank_main.auth_mgr.users["bob"].balance == 20000.0


def test_require_api_unreachable_returns_503_not_500(monkeypatch):
    strict_client = SkeletonServiceClient(base_url="http://127.0.0.1:19999")
    strict_client.require_api = True
    monkeypatch.setattr(bank_main, "skeleton_client", strict_client)

    client = TestClient(bank_main.app)
    client.post("/login", data={"username": "alice", "password": "alice123"}, follow_redirects=False)
    tx_resp = client.post("/transfer", data={"to_user": "bob", "amount": "500"})
    assert tx_resp.status_code == 503
    assert "unreachable" in tx_resp.text.lower() or "error" in tx_resp.text.lower()

    feed_resp = client.get("/api/soc/feed", headers=OPS_AUTH)
    assert feed_resp.status_code == 503
    assert feed_resp.json()["stages"] is None


def test_skeleton_client_non_200_http_error_does_not_fallback():
    sc = SkeletonServiceClient(base_url="http://127.0.0.1:19998")
    sc.require_api = False

    fake_resp = httpx.Response(500, json={"detail": "boom"})
    with patch.object(sc, "_is_api_available", return_value=True):
        with patch.object(sc.http_client, "get", return_value=fake_resp):
            with pytest.raises(RuntimeError, match="HTTP 500"):
                sc.get_stages()


def test_router_client_offline_honest_status_and_no_random_drops():
    rg = RouterGuardClient(kms_url="http://127.0.0.1:19997", max_retries=1)
    status = rg.get_status()
    assert status["status"] == "OFFLINE"
    assert status["connected"] is False
    assert status["qber"] == 0.0
    assert status["key_rate"] == 0
    assert status["dropped_packets"] == 0
    assert status["dropped_packets_observed"] is False
    assert rg.is_healthy() is False


def test_router_cmd_link_status_no_double_path():
    client = TestClient(bank_main.app)
    bank_main.router_client.active_kms_url = "http://127.0.0.1:19997/link_status"
    resp = client.post("/api/router/cmd", json={"command": "link_status"}, headers=OPS_AUTH)
    assert resp.status_code == 200
    cmd = resp.json()["command"]
    assert "/link_status/link_status" not in cmd
    assert cmd.endswith("/link_status")


def test_concurrent_transfers_prevent_double_spend():
    def _send_one(_idx):
        with TestClient(bank_main.app) as c:
            c.post("/login", data={"username": "alice", "password": "alice123"}, follow_redirects=False)
            resp = c.post("/transfer", data={"to_user": "bob", "amount": "20000"})
            return "successfully quantum-signed" in resp.text

    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as ex:
        outcomes = list(ex.map(_send_one, range(5)))

    succeeded = sum(1 for ok in outcomes if ok)
    assert succeeded <= 2
    assert succeeded >= 1
    alice_bal = bank_main.auth_mgr.users["alice"].balance
    bob_bal = bank_main.auth_mgr.users["bob"].balance
    assert alice_bal == 50000.0 - 20000.0 * succeeded
    assert bob_bal == 20000.0 + 20000.0 * succeeded
    assert alice_bal >= 0.0


def test_soc_test_transfer_validation_and_dry_run():
    client = TestClient(bank_main.app)
    assert client.post("/api/soc/test_transfer", json={"amount": "nan"}, headers=OPS_AUTH).status_code == 400
    assert client.post("/api/soc/test_transfer", json={"amount": -100}, headers=OPS_AUTH).status_code == 400
    assert client.post(
        "/api/soc/test_transfer",
        json={"from_user": "alice", "to_user": "alice", "amount": 100},
        headers=OPS_AUTH,
    ).status_code == 400

    ok_resp = client.post(
        "/api/soc/test_transfer",
        json={"from_user": "alice", "to_user": "bob", "amount": 1000},
        headers=OPS_AUTH,
    )
    assert ok_resp.status_code == 200
    body = ok_resp.json()
    assert body["dry_run"] is True
    assert bank_main.auth_mgr.users["alice"].balance == 50000.0
    assert bank_main.auth_mgr.users["bob"].balance == 20000.0


def test_soc_recalc_bound_and_set_qber_validation():
    client = TestClient(bank_main.app)
    assert client.get("/api/soc/recalc_bound?delta=1.0").status_code == 400
    assert client.get("/api/soc/recalc_bound?n=0").status_code == 400
    assert client.post("/api/router/set_qber", json={"qber": "nan"}, headers=OPS_AUTH).status_code == 400
    assert client.post("/api/router/set_qber", json={"qber": 150}, headers=OPS_AUTH).status_code == 400
    assert client.post("/soc/attack/does_not_exist", headers=OPS_AUTH).status_code == 400


def test_mock_kms_contract_and_dashboard_uses_post():
    kms_script = ROOT / "ShorlyNot-Router-Firmware" / "src" / "mock_kms.py"
    src = kms_script.read_text(encoding="utf-8")
    assert "fetch(`/set_qber/${qber}`, { method: 'POST' })" in src
    assert "fetch('/demo/start', { method: 'POST' })" in src
    assert "fetch('/demo/stop', { method: 'POST' })" in src

    proc = subprocess.Popen(
        [sys.executable, str(kms_script), "--port", "18199", "--initial-status", "YELLOW"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        ready = False
        for _ in range(25):
            try:
                if httpx.get("http://127.0.0.1:18199/health", timeout=0.5).status_code == 200:
                    ready = True
                    break
            except Exception:
                time.sleep(0.1)
        assert ready, "mock_kms.py /health did not respond"
        assert httpx.get("http://127.0.0.1:18199/link_status").json()["status"] == "YELLOW"
        assert httpx.get("http://127.0.0.1:18199/set_qber/6.8").status_code == 405
        assert httpx.post("http://127.0.0.1:18199/set_qber/nan").status_code == 400
        assert httpx.post("http://127.0.0.1:18199/set_qber/16.5").status_code == 200
        assert httpx.get("http://127.0.0.1:18199/link_status").json()["status"] == "RED"
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except Exception:
            proc.kill()


def test_smoke_check_fails_when_kms_down_unless_opted_in():
    def fake_get(url, timeout=2.0):
        resp = MagicMock()
        if "/link_status" in url:
            raise httpx.ConnectError("refused")
        resp.status_code = 200
        resp.json.return_value = {"version": "3.0.0", "protocol": "ShorlyNot-QDS-T1"}
        return resp

    with patch.object(smoke_check.httpx, "get", side_effect=fake_get):
        assert smoke_check.check_services(timeout_sec=0.1, allow_no_kms=False) is False
        assert smoke_check.check_services(timeout_sec=0.1, allow_no_kms=True) is True


def test_docs_reconciled_with_live_code():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "Flask on" not in readme
    assert "run_demo.sh" in readme and "8001" in readme and "8081" in readme
    known_lim = (ROOT / "docs" / "KNOWN_LIMITATIONS.md").read_text(encoding="utf-8")
    assert "were stale and removed" in known_lim
