"""Atelier 4 : journaux sans donnée sensible, événements de sécurité, règles d'alerte."""
import io
import json
import uuid

import pytest

from app.observability import configure_logging, redact
from security.alerting.detect import Detector, sensitive_data
from security.alerting.rules import RULES
from tests.conftest import create_bet, fund, psp_post, register

CARD = "4111 1111 1111 1111"  # carte de test Visa (Luhn valide)
PASSWORD = "Tr3s-secret-du-parieur"


@pytest.fixture()
def logs(client):
    buf = io.StringIO()
    configure_logging(buf)
    yield buf
    configure_logging()


def lines(buf) -> list[dict]:
    return [json.loads(line) for line in buf.getvalue().splitlines() if line.strip()]


def events(buf, name) -> list[dict]:
    return [e for e in lines(buf) if e["event"] == name]


def test_masquage_cartes_mots_de_passe_jetons():
    assert redact('{"password": "abc", "user": "bob"}') == '{"password": "***", "user": "bob"}'
    assert redact(f"carte {CARD} refusée") == "carte [CARTE MASQUÉE] refusée"
    assert redact("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJlLXRlc3Q") == \
        "Authorization: ***"
    assert redact("commande 1234567890123") == "commande 1234567890123"  # pas un numéro de carte (Luhn)
    assert redact("company=Acme") == "company=Acme"  # « pan » seulement comme nom de champ complet


def test_aucune_donnee_sensible_dans_les_journaux(client, logs):
    """Mot de passe et carte envoyés partout où un développeur pourrait les journaliser par erreur."""
    client.post("/auth/register", json={"username": "alice", "email": "a@ex.fr", "password": PASSWORD})
    client.post("/auth/login", json={"username": "alice", "password": PASSWORD + "x"})  # échec
    client.post("/auth/register", json={"username": "bob", "email": "b@ex.fr", "password": CARD})  # 422
    tok = client.post("/auth/login", json={"username": "alice", "password": PASSWORD}).json()["access_token"]
    h = {"Authorization": f"Bearer {tok}"}
    client.post("/wallet/withdrawals", json={"amount_cents": 100, "password": CARD}, headers=h)  # ré-auth KO
    psp_post(client, {"id": "evt_x", "type": "payment.succeeded", "data": {"card_number": CARD}}, secret="faux" * 8)

    # erreur imprévue dont le message contient des secrets (cas réel : exception levée par une bibliothèque)
    @client.app.get("/boom")
    def boom():
        raise ValueError(f"échec PSP pour password={PASSWORD} carte={CARD} jeton={tok}")

    from fastapi.testclient import TestClient
    with TestClient(client.app, raise_server_exceptions=False) as c:
        assert c.get("/boom").status_code == 500

    raw = logs.getvalue()
    assert raw, "aucun journal produit"
    for secret in (PASSWORD, CARD, CARD.replace(" ", ""), tok):
        assert secret not in raw
    assert all(sensitive_data(line) is None for line in raw.splitlines())
    crash = events(logs, "http.unhandled_exception")
    assert crash and "ValueError" in crash[0]["exc"] and "[CARTE MASQUÉE]" in crash[0]["exc"]
    assert crash[0]["request_id"]  # l'erreur est corrélable au journal d'accès


def test_evenements_de_securite_et_correlation(client, logs):
    alice = register(client, "alice")
    client.post("/auth/login", json={"username": "alice", "password": "mauvais-mot-de-passe"})
    client.get("/wallet", headers={"Authorization": "Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0.forged-signature"})
    client.get(f"/bets/{uuid.uuid4()}", headers=alice)
    client.post(f"/bets/{uuid.uuid4()}/resolve", json={"outcome": "yes"}, headers=alice)
    r = client.get("/wallet", headers={**alice, "X-Request-ID": "passerelle-1234abcd"})
    assert r.headers["X-Request-ID"] == "passerelle-1234abcd"

    assert events(logs, "auth.failed")[0]["fields"]["username"] == "alice"
    assert events(logs, "auth.token_invalid")[0]["fields"]["reason"] == "InvalidAlgorithmError"  # alg=none refusé
    assert events(logs, "bet.access_denied")[0]["fields"]["exists"] is False
    assert events(logs, "authz.admin_denied")
    access = [e for e in events(logs, "http.request") if e["request_id"] == "passerelle-1234abcd"]
    assert access[0]["fields"]["status"] == 200 and access[0]["fields"]["user_id"]


def test_echecs_de_paiement_consecutifs_declenchent_pay01(client, logs):
    alice = register(client, "alice")

    def deposit(kind):
        dep = client.post("/wallet/deposits", json={"amount_cents": 1000}, headers=alice).json()
        assert psp_post(client, {"id": f"evt_{uuid.uuid4().hex}", "type": kind,
                                 "data": {"deposit_id": dep["id"], "amount_cents": 1000,
                                          "reason": "card_declined"}}).status_code == 200

    for kind in ("payment.failed", "payment.failed", "payment.succeeded", "payment.failed", "payment.failed"):
        deposit(kind)
    det = Detector()
    for line in logs.getvalue().splitlines():
        det.feed_line(line)
    assert not [a for a in det.alerts if a["rule"] == "PAY-01"]  # le succès remet le compteur à zéro
    deposit("payment.failed")  # 3e échec consécutif
    det2 = Detector()
    for line in logs.getvalue().splitlines():
        det2.feed_line(line)
    pay = [a for a in det2.alerts if a["rule"] == "PAY-01"]
    assert len(pay) == 1 and pay[0]["severity"] == "Haute"


def _entry(ts, event, **fields):
    return {"ts": f"2026-12-02T10:{ts // 60:02d}:{ts % 60:02d}+00:00", "event": event, "fields": fields}


def test_regles_seuils_fenetres_et_valeurs_distinctes():
    det = Detector()
    for i in range(9):  # 9 identifiants différents : sous le seuil de credential stuffing
        det.feed(_entry(i, "auth.failed", ip="203.0.113.9", username=f"user{i}"))
    det.feed(_entry(10, "auth.failed", ip="203.0.113.9", username="user0"))  # doublon : ne compte pas
    assert not [a for a in det.alerts if a["rule"] == "AUTH-02"]
    det.feed(_entry(11, "auth.failed", ip="203.0.113.9", username="user9"))
    assert [a["severity"] for a in det.alerts if a["rule"] == "AUTH-02"] == ["Critique"]
    # expiration normale d'un jeton : pas une attaque
    for i in range(10):
        det.feed(_entry(20 + i, "auth.token_invalid", ip="198.51.100.1", reason="ExpiredSignatureError"))
    assert not [a for a in det.alerts if a["rule"] == "AUTH-03"]
    det.feed(_entry(40, "withdrawal.requested", user_id="u1", amount_cents=150_000))
    assert [a["rule"] for a in det.alerts][-1] == "FIN-01"


def test_ligne_non_masquee_declenche_data01():
    det = Detector()
    det.feed_line(json.dumps({"ts": "2026-12-02T10:00:00+00:00", "event": "log", "msg": f"debug carte {CARD}"}))
    det.feed_line(json.dumps({"ts": "2026-12-02T10:00:01+00:00", "event": "log", "fields": {"password": "x1"}}))
    assert [a["rule"] for a in det.alerts] == ["DATA-01"]  # une alerte par fenêtre
    assert sensitive_data(json.dumps({"fields": {"password": "***"}})) is None


def test_chaque_regle_est_complete():
    ids = [r.id for r in RULES]
    assert len(ids) == len(set(ids)) and len(RULES) >= 15
    for r in RULES:
        assert r.name and r.condition and r.response and r.severity in ("Critique", "Haute", "Moyenne")


def test_parieur_peut_jouer_sans_que_rien_ne_fuie(client, logs):
    bookie, alice = register(client, "bookie"), register(client, "alice")
    fund(client, alice)
    bet = create_bet(client, bookie)
    client.post(f"/bets/{bet['id']}/invitations", json={"username": "alice"}, headers=bookie)
    r = client.post(f"/bets/{bet['id']}/wagers", json={"outcome": "yes", "stake_cents": 1000},
                    headers={**alice, "Idempotency-Key": uuid.uuid4().hex})
    assert r.status_code == 201
    assert all(sensitive_data(line) is None for line in logs.getvalue().splitlines())
