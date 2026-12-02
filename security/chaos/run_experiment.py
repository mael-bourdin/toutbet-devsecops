"""Expériences de chaos engineering sur ToutBet' (serveur réel, 2 workers, base SQLite dédiée).

    python security/chaos/run_experiment.py creation_paris_hs        # une expérience
    python security/chaos/run_experiment.py all                      # les quatre

Déroulé : état stable (20 s) -> injection de la panne (40 s) -> retour à la normale (20 s), sous un trafic
continu de parieurs (consulter, miser, déposer) et d'un bookie (créer des paris).

Condition d'arrêt (vérifiée chaque seconde, sur les 10 dernières secondes) : si plus de 5 % des MISES
échouent (5xx ou délai dépassé), si la latence p95 des mises dépasse 2 s, ou si un invariant financier est
violé, la panne est retirée immédiatement (suppression du fichier de chaos, relu à chaud par le serveur).
Résultats : reports/chaos/<expérience>/ (résumé, chronologie JSON, journaux serveur, alertes, invariants).
"""
import json
import os
import random
import secrets
import shutil
import statistics
import subprocess
import sys
import threading
import time
import uuid
import hashlib
import hmac
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

EXPERIMENTS = {
    "psp_latence": {
        "titre": "L'API du PSP répond en 10 s",
        "faults": {"psp_api": {"latency_ms": 10_000}},
        "feature": "deposit",
    },
    "creation_paris_hs": {
        "titre": "Le service de création de paris est hors service",
        "faults": {"bet_creation": {"error_rate": 1.0}},
        "feature": "create_bet",
    },
    "bdd_lente": {
        "titre": "La base de données ajoute 30 ms à chaque requête SQL",
        "faults": {"db": {"latency_ms": 30}},
        "feature": None,
    },
    "garde_fou": {
        "titre": "Test du garde-fou : 30 % des requêtes SQL échouent",
        "faults": {"db": {"error_rate": 0.3}},
        "feature": None,
    },
}
PHASES = (("stable", 20), ("injection", 40), ("retour", 20))
PARIEURS, BETS_PER_USER, PERIOD_S = 12, 30, 3.0
STOP_ERROR_RATE, STOP_P95_MS, STOP_WINDOW_S, STOP_MIN_SAMPLES = 0.05, 2000, 10, 10
PORT = 8765
BASE = f"http://127.0.0.1:{PORT}"
PASSWORD = "motdepasse-solide-42"


class Recorder:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.samples: list[dict] = []
        self.phase = "stable"
        self.t0 = time.time()

    def add(self, op: str, status: int, ms: float) -> None:
        with self.lock:
            self.samples.append({"t": round(time.time() - self.t0, 2), "phase": self.phase, "op": op,
                                 "status": status, "ms": round(ms, 1)})

    def window(self, op: str, seconds: float) -> list[dict]:
        now = time.time() - self.t0
        with self.lock:
            return [s for s in self.samples if s["op"] == op and now - s["t"] <= seconds]


def classify(op: str, status: int, feature: str | None, phase: str) -> str:
    if 200 <= status < 300:
        return "ok"
    if status == 429:
        return "limite"
    if status == 503 and op in ("create_bet", "deposit"):
        return "degrade"  # refus propre et attendu d'une fonctionnalité en panne (Retry-After)
    if status == 0 or status >= 500:
        return "erreur"
    return "refus_metier"


def call(client: httpx.Client, rec: Recorder, op: str, method: str, url: str, **kw) -> httpx.Response | None:
    start = time.perf_counter()
    try:
        r = client.request(method, url, **kw)
        status = r.status_code
    except httpx.HTTPError:
        r, status = None, 0  # délai dépassé ou connexion refusée
    rec.add(op, status, (time.perf_counter() - start) * 1000)
    return r


def ip_headers() -> dict:
    return {"X-Forwarded-For": f"10.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}"}


def account(client: httpx.Client, prefix: str) -> tuple[str, dict]:
    name = f"{prefix}_{uuid.uuid4().hex[:10]}"
    ip = ip_headers()
    client.post("/auth/register", json={"username": name, "email": f"{name}@ex.fr", "password": PASSWORD}, headers=ip)
    tok = client.post("/auth/login", json={"username": name, "password": PASSWORD}, headers=ip).json()["access_token"]
    return name, {"Authorization": f"Bearer {tok}", **ip}


def fund(client: httpx.Client, headers: dict, amount: int, secret: str) -> None:
    dep = client.post("/wallet/deposits", json={"amount_cents": amount}, headers=headers).json()
    raw = json.dumps({"id": f"evt_{uuid.uuid4().hex}", "type": "payment.succeeded",
                      "data": {"deposit_id": dep["id"], "amount_cents": amount}}).encode()
    ts = int(time.time())
    sig = hmac.new(secret.encode(), f"{ts}.".encode() + raw, hashlib.sha256).hexdigest()
    r = client.post("/payments/webhook", content=raw,
                    headers={"PSP-Signature": f"t={ts},v1={sig}", "Content-Type": "application/json"})
    r.raise_for_status()


def bet_body() -> dict:
    return {"title": "Le chaos va-t-il tout casser ?", "min_stake_cents": 100,
            "closes_at": (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat()}


def invariants() -> list[str]:
    """Contrôles financiers lus directement en base (mêmes règles que security/iast/check_invariants.py)."""
    from sqlalchemy import func, select

    from app.db import SessionLocal
    from app.models import LedgerEntry
    with SessionLocal() as db:
        problems = []
        total = db.scalar(select(func.coalesce(func.sum(LedgerEntry.amount_cents), 0)))
        if total != 0:
            problems.append(f"grand livre déséquilibré ({total})")
        neg = db.execute(select(LedgerEntry.account).where(LedgerEntry.account.like("user:%"))
                         .group_by(LedgerEntry.account).having(func.sum(LedgerEntry.amount_cents) < 0)).all()
        if neg:
            problems.append(f"{len(neg)} solde(s) négatif(s)")
        return problems


def run(name: str) -> dict:
    exp = EXPERIMENTS[name]
    out = ROOT / "reports" / "chaos" / name
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    work = Path(os.environ.get("TMPDIR", "/tmp")) / f"toutbet-chaos-{uuid.uuid4().hex[:8]}"
    work.mkdir()
    chaos_file, db_url = work / "chaos.json", f"sqlite:///{work / 'chaos.db'}"
    env = {**os.environ, "TOUTBET_DATABASE_URL": db_url, "TOUTBET_CHAOS_ENABLED": "1",
           "TOUTBET_CHAOS_FILE": str(chaos_file), "PYTHONUNBUFFERED": "1"}
    for var in ("TOUTBET_JWT_SECRET", "TOUTBET_AUDIT_KEY", "TOUTBET_PSP_WEBHOOK_SECRET"):
        env.setdefault(var, secrets.token_hex(32))
    os.environ.update({k: env[k] for k in ("TOUTBET_DATABASE_URL", "TOUTBET_JWT_SECRET", "TOUTBET_AUDIT_KEY",
                                           "TOUTBET_PSP_WEBHOOK_SECRET")})
    log = open(out / "server.log", "w")
    server = subprocess.Popen([sys.executable, "-m", "uvicorn", "app.main:app", "--port", str(PORT), "--workers", "2",
                               "--no-server-header", "--log-level", "warning"], cwd=ROOT, env=env, stdout=log,
                              stderr=subprocess.STDOUT)
    try:
        result = _run(name, exp, out, chaos_file, env)
    finally:
        chaos_file.unlink(missing_ok=True)
        server.terminate()
        server.wait(10)
        log.close()
        shutil.rmtree(work, ignore_errors=True)
    for f in out.iterdir():  # rapports publiés : pas de chemin local (piles d'appels des erreurs 500)
        f.write_text(f.read_text().replace(str(ROOT), "<depot>").replace(str(Path.home()), "<home>"))
    return result


def _run(name: str, exp: dict, out: Path, chaos_file: Path, env: dict) -> dict:
    from app.db import init_engine
    from app.models import Invitation, User

    for _ in range(100):
        try:
            if httpx.get(f"{BASE}/health", timeout=1).status_code == 200:
                break
        except httpx.HTTPError:
            time.sleep(0.1)
    init_engine(env["TOUTBET_DATABASE_URL"])
    from app.db import SessionLocal

    setup = httpx.Client(base_url=BASE, timeout=10)
    parieurs = [account(setup, "parieur") for _ in range(PARIEURS)]
    for _, h in parieurs:
        fund(setup, h, 10_000, env["TOUTBET_PSP_WEBHOOK_SECRET"])
    bets = []
    for _ in range(BETS_PER_USER // 10):  # 10 paris par bookie : sous la limite de 30 écritures/min
        _, bh = account(setup, "bookie")
        bets += [setup.post("/bets", json=bet_body(), headers=bh).json()["id"] for _ in range(10)]
    with SessionLocal() as db:  # invitations écrites en base (seul le bookie invite, limité en débit)
        ids = {n: db.query(User.id).filter_by(username=n).scalar() for n, _ in parieurs}
        db.add_all([Invitation(bet_id=b, user_id=ids[n]) for n, _ in parieurs for b in bets])
        db.commit()
    _, bookie_h = account(setup, "bookieactif")

    rec, stop = Recorder(), threading.Event()
    timeline: dict = {"aborted": None, "events": []}

    def parieur(headers: dict) -> None:
        c = httpx.Client(base_url=BASE, timeout=5)
        queue, i = list(bets), 0
        random.shuffle(queue)
        time.sleep(random.random() * PERIOD_S)
        while not stop.is_set() and queue:
            t = time.time()
            call(c, rec, "wallet", "GET", "/wallet", headers=headers)
            bet = queue.pop()
            call(c, rec, "read_bet", "GET", f"/bets/{bet}", headers=headers)
            call(c, rec, "wager", "POST", f"/bets/{bet}/wagers", json={"outcome": random.choice(["yes", "no"]),
                 "stake_cents": 100}, headers={**headers, "Idempotency-Key": uuid.uuid4().hex})
            if i % 6 == 0:
                call(c, rec, "deposit", "POST", "/wallet/deposits", json={"amount_cents": 1000}, headers=headers)
            i += 1
            stop.wait(max(0.0, PERIOD_S - (time.time() - t)))

    def bookie() -> None:
        c = httpx.Client(base_url=BASE, timeout=5)
        while not stop.is_set():
            call(c, rec, "create_bet", "POST", "/bets", json=bet_body(), headers=bookie_h)
            stop.wait(2.5)

    def guard() -> None:
        """Arrêt d'urgence : évalué chaque seconde pendant l'injection."""
        last_inv = 0.0
        while not stop.is_set():
            time.sleep(1)
            if rec.phase != "injection" or not chaos_file.exists():
                continue
            w = rec.window("wager", STOP_WINDOW_S)
            reason = None
            if len(w) >= STOP_MIN_SAMPLES:
                err = sum(classify("wager", s["status"], None, "") == "erreur" for s in w) / len(w)
                p95 = statistics.quantiles([s["ms"] for s in w], n=20)[-1]
                if err > STOP_ERROR_RATE:
                    reason = f"{err:.0%} des mises en échec sur {STOP_WINDOW_S} s (seuil {STOP_ERROR_RATE:.0%})"
                elif p95 > STOP_P95_MS:
                    reason = f"latence p95 des mises {p95:.0f} ms (seuil {STOP_P95_MS} ms)"
            if reason is None and time.time() - last_inv >= 5:
                last_inv = time.time()
                problems = invariants()
                if problems:
                    reason = "invariant financier violé : " + ", ".join(problems)
            if reason:
                chaos_file.unlink(missing_ok=True)  # retrait immédiat de la panne
                timeline["aborted"] = {"t": round(time.time() - rec.t0, 1), "reason": reason}
                timeline["events"].append(timeline["aborted"] | {"what": "ARRÊT D'URGENCE"})

    threads = [threading.Thread(target=parieur, args=(h,), daemon=True) for _, h in parieurs]
    threads += [threading.Thread(target=bookie, daemon=True), threading.Thread(target=guard, daemon=True)]
    rec.t0 = time.time()
    for th in threads:
        th.start()
    for phase, duration in PHASES:
        rec.phase = phase
        if phase == "injection":
            chaos_file.write_text(json.dumps(exp["faults"]))
            timeline["events"].append({"t": round(time.time() - rec.t0, 1), "what": "injection", "faults": exp["faults"]})
        if phase == "retour" and chaos_file.exists():
            chaos_file.unlink()
            timeline["events"].append({"t": round(time.time() - rec.t0, 1), "what": "fin de l'injection"})
        time.sleep(duration)
    stop.set()
    for th in threads:
        th.join(10)

    health = httpx.get(f"{BASE}/health").json()
    summary = summarize(rec.samples, exp.get("feature"))
    problems = invariants()
    inv = subprocess.run([sys.executable, "security/iast/check_invariants.py"], cwd=ROOT, capture_output=True,
                         text=True, env={**env, "IAST_LOG": "/nonexistent"})
    (out / "invariants.txt").write_text(inv.stdout)
    time.sleep(0.5)
    alerts = subprocess.run([sys.executable, "security/alerting/detect.py", str(out / "server.log")], cwd=ROOT,
                            capture_output=True, text=True)
    (out / "alertes.jsonl").write_text(alerts.stdout)
    result = {"experience": name, "titre": exp["titre"], "faults": exp["faults"],
              "phases": [{"nom": p, "duree_s": d} for p, d in PHASES], "timeline": timeline, "resume": summary,
              "invariants_ok": not problems and inv.returncode == 0, "health_apres": health,
              "alertes": [json.loads(line) for line in alerts.stdout.splitlines() if line.strip()]}
    (out / "resultat.json").write_text(json.dumps(result, ensure_ascii=False, indent=1))
    (out / "echantillons.json").write_text(json.dumps(rec.samples))
    (out / "resume.txt").write_text(render(result))
    print(render(result))
    return result


def summarize(samples: list[dict], feature: str | None) -> dict:
    res: dict = defaultdict(dict)
    for phase, _ in PHASES:
        for op in ("wallet", "read_bet", "wager", "deposit", "create_bet"):
            s = [x for x in samples if x["phase"] == phase and x["op"] == op]
            if not s:
                continue
            kinds = defaultdict(int)
            for x in s:
                kinds[classify(op, x["status"], feature, phase)] += 1
            ms = sorted(x["ms"] for x in s)
            res[phase][op] = {"n": len(s), **kinds, "p50_ms": round(ms[len(ms) // 2]),
                              "p95_ms": round(ms[min(len(ms) - 1, int(len(ms) * 0.95))])}
    return res


def render(r: dict) -> str:
    lines = [f"Expérience : {r['experience']} - {r['titre']}", f"Panne injectée : {json.dumps(r['faults'])}"]
    ab = r["timeline"]["aborted"]
    lines.append(f"Arrêt d'urgence : {'NON' if not ab else f'OUI à t={ab['t']} s - ' + ab['reason']}")
    for phase, ops in r["resume"].items():
        lines.append(f"\n[{phase}]")
        lines.append(f"  {'opération':<11} {'n':>4} {'ok':>4} {'dégradé':>8} {'limité':>7} {'erreur':>7} "
                     f"{'métier':>7} {'p50 ms':>7} {'p95 ms':>7}")
        for op, v in ops.items():
            lines.append(f"  {op:<11} {v['n']:>4} {v.get('ok', 0):>4} {v.get('degrade', 0):>8} {v.get('limite', 0):>7} "
                         f"{v.get('erreur', 0):>7} {v.get('refus_metier', 0):>7} {v['p50_ms']:>7} {v['p95_ms']:>7}")
    lines.append(f"\nInvariants financiers après l'expérience : {'OK' if r['invariants_ok'] else 'KO'}")
    lines.append(f"/health après l'expérience : {json.dumps(r['health_apres'])}")
    lines.append("Alertes déclenchées : " + (", ".join(sorted({f"{a['rule']} ({a['severity']})" for a in r['alertes']}))
                                            or "aucune"))
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    names = list(EXPERIMENTS) if sys.argv[1:] in ([], ["all"]) else sys.argv[1:]
    for n in names:
        run(n)
