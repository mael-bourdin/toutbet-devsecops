"""Atelier 4 : mode dégradé, disjoncteurs et injection de pannes."""
import dataclasses
import json
import time

import pytest

from app.config import get_settings
from app.resilience import bet_creation_breaker
from tests.conftest import create_bet, fund, register, wager


@pytest.fixture()
def chaos_file(tmp_path, monkeypatch):
    path = tmp_path / "chaos.json"
    monkeypatch.setenv("TOUTBET_CHAOS_ENABLED", "1")
    monkeypatch.setenv("TOUTBET_CHAOS_FILE", str(path))

    def inject(faults: dict | None):
        if faults is None:
            path.unlink(missing_ok=True)
        else:
            path.write_text(json.dumps(faults))
            t = time.time() + 1  # mtime différent même si deux écritures tombent dans la même seconde
            import os
            os.utime(path, (t, t))
    return inject


def _bet_body():
    from datetime import datetime, timedelta, timezone
    return {"title": "Pari en panne", "closes_at": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()}


def test_creation_de_paris_hs_le_reste_de_l_application_fonctionne(client, chaos_file):
    bookie, alice = register(client, "bookie"), register(client, "alice")
    fund(client, alice)
    bet = create_bet(client, bookie)  # pari créé AVANT la panne
    client.post(f"/bets/{bet['id']}/invitations", json={"username": "alice"}, headers=bookie)

    chaos_file({"bet_creation": {"error_rate": 1.0}})
    codes = [client.post("/bets", json=_bet_body(), headers=bookie).status_code for _ in range(7)]
    assert codes == [503] * 7  # jamais de 500 : un refus propre avec Retry-After
    r = client.post("/bets", json=_bet_body(), headers=bookie)
    assert int(r.headers["Retry-After"]) > 1 and "paris en cours" in r.json()["detail"]
    assert bet_creation_breaker.state == "open"
    assert client.get("/health").json() == {"status": "degraded",
                                            "features": {"bet_creation": "open", "payments": "closed"}}

    # pendant la panne : consulter, miser, consulter son solde, déposer restent possibles
    assert client.get(f"/bets/{bet['id']}", headers=alice).status_code == 200
    assert wager(client, alice, bet["id"], stake=1000).status_code == 201
    assert client.get("/wallet", headers=alice).json()["balance_cents"] == 9000
    assert client.post("/wallet/deposits", json={"amount_cents": 500}, headers=alice).status_code == 201

    # retour à la normale : le disjoncteur laisse passer un appel d'essai après son délai
    chaos_file(None)
    bet_creation_breaker.opened_at -= bet_creation_breaker.reset_after_s
    assert client.post("/bets", json=_bet_body(), headers=bookie).status_code == 201
    assert bet_creation_breaker.state == "closed"
    assert client.get("/health").json()["status"] == "ok"


def test_interrupteur_manuel_de_creation(client, monkeypatch):
    bookie = register(client, "bookie")
    monkeypatch.setenv("TOUTBET_FEATURE_BET_CREATION", "0")
    r = client.post("/bets", json=_bet_body(), headers=bookie)
    assert r.status_code == 503 and r.headers["Retry-After"] == "300"
    assert client.get("/health").json()["features"]["bet_creation"] == "disabled"


def test_psp_lent_delai_borne_et_aucun_debit(client, chaos_file, monkeypatch):
    fast = dataclasses.replace(get_settings(), psp_timeout_seconds=0.2)
    monkeypatch.setattr("app.routers.wallet.get_settings", lambda: fast)
    alice = register(client, "alice")
    chaos_file({"psp_api": {"latency_ms": 10_000}})  # le PSP met 10 s à répondre
    start = time.perf_counter()
    r = client.post("/wallet/deposits", json={"amount_cents": 1000}, headers=alice)
    assert r.status_code == 503 and time.perf_counter() - start < 2  # coupé au délai, pas 10 s
    assert client.get("/wallet", headers=alice).json()["balance_cents"] == 0
    for _ in range(2):  # 3 échecs : le disjoncteur PSP s'ouvre, les appels suivants échouent sans attendre
        client.post("/wallet/deposits", json={"amount_cents": 1000}, headers=alice)
    start = time.perf_counter()
    assert client.post("/wallet/deposits", json={"amount_cents": 1000}, headers=alice).status_code == 503
    assert time.perf_counter() - start < 0.15
    assert client.get("/health").json()["features"]["payments"] == "open"


def test_chaos_inactif_sans_drapeau(client, tmp_path, monkeypatch):
    """Sécurité : le fichier de pannes seul ne suffit pas (TOUTBET_CHAOS_ENABLED=1 obligatoire)."""
    path = tmp_path / "chaos.json"
    path.write_text(json.dumps({"bet_creation": {"error_rate": 1.0}}))
    monkeypatch.setenv("TOUTBET_CHAOS_FILE", str(path))
    monkeypatch.delenv("TOUTBET_CHAOS_ENABLED", raising=False)
    assert client.post("/bets", json=_bet_body(), headers=register(client, "bookie")).status_code == 201


def test_latence_base_de_donnees_injectee(client, chaos_file):
    alice = register(client, "alice")
    chaos_file({"db": {"latency_ms": 20}})
    start = time.perf_counter()
    assert client.get("/wallet", headers=alice).status_code == 200
    assert time.perf_counter() - start >= 0.04  # au moins 2 requêtes SQL ralenties
    chaos_file(None)
