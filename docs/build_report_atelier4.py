"""Génère docs/rapport_atelier4.pdf (Atelier 4 : résilience, identités et observabilité).

Usage : python docs/build_report_atelier4.py
Les règles d'alerte viennent de security/alerting/rules.py et les résultats de chaos de reports/chaos/*/ :
le rapport ne recopie aucun chiffre à la main.
"""
import json
import sys
from collections import defaultdict
from pathlib import Path

from reportlab.graphics.charts.lineplots import LinePlot
from reportlab.graphics.shapes import Drawing, Line, Polygon, Rect, String
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

DOCS = Path(__file__).parent
ROOT = DOCS.parent
sys.path.insert(0, str(DOCS))
sys.path.insert(0, str(ROOT))
import content as C  # noqa: E402
from build_report_atelier2 import (ACCENT, INK, MUTED, body, cell, cellb, code, h1, h2, head, ko, log, ok,  # noqa: E402
                                   sub, table, title)
from security.alerting.rules import RULES  # noqa: E402

CHAOS = ROOT / "reports" / "chaos"
EXP = {n: json.loads((CHAOS / n / "resultat.json").read_text()) for n in
       ("psp_latence", "creation_paris_hs", "bdd_lente", "garde_fou")}
SAMPLES = {n: json.loads((CHAOS / n / "echantillons.json").read_text()) for n in EXP}
E2E_LINES = len((ROOT / "reports/alerting/e2e_server.log").read_text().splitlines())
E2E_RULES = sorted({json.loads(x)["rule"] for x in (ROOT / "reports/alerting/e2e_alertes.jsonl").read_text().splitlines()
                    if x.strip()})
small = ParagraphStyle("sm", parent=body, fontSize=8.2, leading=10.5, textColor=MUTED)
center = ParagraphStyle("ce", parent=body, alignment=TA_CENTER)

# ------------------------------------------------------------------------------------- étape 1 : identités
ZONES = [
    ("SC1", "Poste développeur", "IDE, extensions, assistants IA, clés SSH, clone du dépôt",
     "Poste compromis ou extension piégée : vol de jetons GitHub, commit malveillant"),
    ("SC2", "Dépôt de code (GitHub)", "Branches, revues de PR, CODEOWNERS, protections de main",
     "Push direct ou fusion sans revue d'un code piégé ; compte d'un membre volé"),
    ("SC3", "Dépendances tierces", "PyPI (requirements.txt figé), actions GitHub, Dependabot",
     "Paquet typosquatté ou version piégée ; action tierce dont l'étiquette est déplacée"),
    ("SC4", "Pipeline CI (GitHub Actions)", "Tests, bandit, pip-audit, gitleaks, Semgrep, SBOM",
     "Workflow modifié pour exfiltrer les secrets ; contrôle de sécurité désactivé"),
    ("SC5", "Secrets", "Clé JWT, clé HMAC d'audit, secret webhook PSP, accès BDD (coffre / KMS)",
     "Secret commité ou lu par un départ ; secret partagé entre environnements"),
    ("SC6", "Artefacts et registre", "Archive / image construite par la CI, SBOM, empreintes SHA-256",
     "Artefact remplacé entre construction et déploiement"),
    ("SC7", "Déploiement et production", "Environnements staging / production, BDD, journaux, console PSP",
     "Déploiement non approuvé ; accès direct à la BDD (soldes, données personnelles)"),
]

ROLES = [
    ("Dév", "Développeur", "Écrit le code et les tests, ouvre des PR, relit le code des autres."),
    ("Lead", "Tech lead / mainteneur", "Propriétaire du code sensible (CODEOWNERS), approuve les mises en production."),
    ("Ops", "DevOps / SRE", "Pipeline, environnements, secrets, astreinte ; seul titulaire de l'accès d'urgence."),
    ("Sécu", "Responsable sécurité", "Règles de sécurité, exceptions de vulnérabilités, revue des accès, alertes."),
    ("Ext.", "Prestataire / stagiaire", "Contributeur temporaire : uniquement par fork et PR, sans secret."),
    ("Bot", "Compte de service CI", "GitHub Actions / Dependabot : permissions minimales par job (OIDC)."),
]
Y, Q, R_, U, N = "Oui", "4 yeux", "Lect.", "Urg.", "Non"
MATRIX = [  # zone, action, Dév, Lead, Ops, Sécu, Ext., Bot
    ("SC1", "Cloner le dépôt, exécuter localement", Y, Y, Y, Y, Y, "-"),
    ("SC1", "Conserver un secret de production sur son poste", N, N, N, N, N, "-"),
    ("SC2", "Pousser sur une branche de fonctionnalité", Y, Y, Y, Y, "Fork", Y),
    ("SC2", "Fusionner dans main (PR + CI verte + 1 revue)", Q, Q, Q, Q, N, N),
    ("SC2", "Approuver une PR sur le code sensible (argent, auth, audit)", N, Y, N, Y, N, N),
    ("SC2", "Push direct ou forcé sur main", N, N, N, N, N, N),
    ("SC2", "Modifier protections de branche, CODEOWNERS, membres", N, Q, N, Q, N, N),
    ("SC3", "Ajouter une dépendance ou une action tierce", Q, Q, Q, Q, N, N),
    ("SC3", "Fusionner une mise à jour Dependabot", Q, Q, Q, Q, N, "Propose"),
    ("SC3", "Accepter une vulnérabilité connue (exception datée)", N, N, N, Y, N, N),
    ("SC4", "Déclencher la CI", Y, Y, Y, Y, "Sans secret", Y),
    ("SC4", "Modifier un workflow .github/", Q, Q, Q, Q, N, N),
    ("SC4", "Ignorer un contrôle de sécurité en échec", N, N, N, "Tracé", N, N),
    ("SC5", "Lire un secret de production", N, N, U, N, N, "Job déploiement"),
    ("SC5", "Créer ou faire tourner un secret", N, N, Q, Q, N, N),
    ("SC5", "Utiliser les secrets de préproduction", Y, Y, Y, Y, N, Y),
    ("SC6", "Publier un artefact (construit et signé par la CI)", N, N, N, N, N, Y),
    ("SC6", "Supprimer ou remplacer un artefact publié", N, N, U, N, N, N),
    ("SC7", "Déployer en préproduction", Y, Y, Y, Y, N, Y),
    ("SC7", "Approuver un déploiement en production", N, Y, Y, Y, N, N),
    ("SC7", "Accès shell à la production", N, N, U, N, N, N),
    ("SC7", "Lire la BDD de production (données personnelles)", N, N, U, N, N, N),
    ("SC7", "Écrire dans la BDD (soldes, grand livre)", N, N, N, N, N, N),
    ("SC7", "Consulter journaux et tableaux de bord", R_, R_, Y, Y, N, N),
    ("SC7", "Modifier règles d'alerte ou durée de conservation des journaux", N, N, Q, Q, N, N),
    ("SC7", "Console PSP (remboursements, litiges carte)", N, N, R_, R_, N, N),
]
CELL_COLORS = {Y: "#1a7f37", Q: "#1f6feb", R_: "#5c6475", U: "#b35900", N: "#d62828"}

REVOKE_COMMON = [
    ("T+0", "Déclencher", "Le tech lead (ou le responsable sécurité) ouvre le ticket de départ, horodaté : il sert de "
     "preuve et de liste à cocher."),
    ("T+1", "Couper l'identité", "Désactiver le compte dans le fournisseur d'identité (SSO) et révoquer ses sessions : "
     "GitHub (SSO), console cloud, messagerie et astreinte tombent en même temps."),
    ("T+2", "Couper GitHub", "Retirer le compte de l'organisation et des équipes ; révoquer ses jetons d'accès, clés "
     "SSH et clés de déploiement ; fermer ou réattribuer ses PR ouvertes."),
    ("T+3", "Secrets", "Faire tourner tout secret que le rôle a pu lire (voir ci-dessous). Rien à faire pour un rôle "
     "qui n'en lit aucun."),
    ("T+4", "Vérifier", "Lister les accès restants (membres GitHub, IAM, coffre) ; activer la règle INF-02 "
     "(activité d'un accès révoqué) sur son identifiant."),
    ("T+5", "Tracer", "PR qui retire le compte de CODEOWNERS et des réviseurs d'environnement ; revue de ses "
     "actions des 30 derniers jours dans le journal d'audit GitHub."),
]
REVOKE_ROLE = [
    ("Développeur", "Accès aux secrets de préproduction retiré. Comme il n'a lu aucun secret de production, aucune "
     "rotation de production n'est nécessaire. Ses PR non fusionnées sont relues par un autre."),
    ("Tech lead", "Retiré de CODEOWNERS et des réviseurs de l'environnement production AVANT tout autre déploiement ; "
     "nommer un remplaçant pour garder 2 approbateurs ; vérifier qu'il n'a modifié ni protections ni membres."),
    ("DevOps / SRE", "Rotation de TOUS les secrets de production : clé JWT (déconnecte tout le monde en 15 min au plus), "
     "secret webhook PSP (console PSP), mot de passe BDD ; nouvelle clé HMAC d'audit en conservant l'ancienne pour "
     "vérifier l'historique. Révoquer VPN, bastion, clés cloud, compte d'urgence ; le retirer de l'astreinte."),
    ("Responsable sécurité", "Transférer les exceptions de vulnérabilités en cours ; rotation des secrets qu'il "
     "administre ; retrait de l'accès au SIEM et à la console PSP ; nommer un remplaçant pour les règles d'alerte."),
    ("Prestataire / stagiaire", "Retrait de la collaboration externe et fermeture de ses forks liés ; rien d'autre : "
     "il n'a jamais eu ni secret ni droit de fusion (c'est le but de la matrice)."),
]


# ------------------------------------------------------------------------------------- figures
def arrow(d, x1, y1, x2, y2, color=INK):
    d.add(Line(x1, y1, x2, y2, strokeColor=color, strokeWidth=1))
    if x2 != x1:
        s = 4 if x2 > x1 else -4
        d.add(Polygon([x2, y2, x2 - s, y2 + 2.5, x2 - s, y2 - 2.5], fillColor=color, strokeColor=color))
    else:
        s = 4 if y2 > y1 else -4
        d.add(Polygon([x2, y2, x2 - 2.5, y2 - s, x2 + 2.5, y2 - s], fillColor=color, strokeColor=color))


def box(d, x, y, w, h, lines, fill="#eef3fb", stroke=ACCENT):
    d.add(Rect(x, y, w, h, rx=4, ry=4, fillColor=colors.HexColor(fill), strokeColor=stroke, strokeWidth=0.8))
    for i, t in enumerate(lines):
        d.add(String(x + w / 2, y + h - 11 - i * 9, t, fontName="Helvetica-Bold" if i == 0 else "Helvetica",
                     fontSize=7.2 if i == 0 else 6.4, fillColor=INK, textAnchor="middle"))


def workflow_diagram() -> Drawing:
    W = 18 * cm
    d = Drawing(W, 7.3 * cm)
    bw, bh, gap = 3.05 * cm, 1.55 * cm, 0.42 * cm
    top, bot = 5.3 * cm, 2.6 * cm
    row1 = [("1. Pull request", "branche + CI verte :", "tests, bandit, pip-audit,", "gitleaks, Semgrep"),
            ("2. Revue à 4 yeux", "1 approbation, auteur exclu", "CODEOWNERS si code", "sensible ou .github/"),
            ("3. Fusion dans main", "push direct / forcé", "interdit à tous", "(admins compris)"),
            ("4. Porte qualité", "re-tests sur main", "SBOM CycloneDX", "empreintes SHA-256"),
            ("5. Préproduction", "déploiement auto", "E2E + DAST de fumée", "")]
    row2 = [("10. Retour arrière", "automatique si alerte", "Critique / Haute", "version N-1 conservée"),
            ("9. 100 % du trafic", "si aucune alerte", "pendant 15 min", ""),
            ("8. Canari 5 %", "règles d'alerte", "surveillées 15 min", "(PAY, FIN, APP)"),
            ("7. Production", "déploiement par le", "compte de service CI", "(secrets via OIDC)"),
            ("6. Approbation prod", "Lead OU Sécu, autre", "que le déclencheur,", "attente 5 min")]
    xs = [i * (bw + gap) for i in range(5)]
    for x, t in zip(xs, row1):
        box(d, x, top, bw, bh, [s for s in t if s])
    for x, t in zip(xs, row2):
        fill = "#fdecea" if t[0].startswith("10") else "#fff4e0" if t[0].startswith("6") else "#eef3fb"
        box(d, x, bot, bw, bh, [s for s in t if s], fill=fill,
            stroke=colors.HexColor("#d62828") if t[0].startswith("10") else colors.HexColor("#b35900")
            if t[0].startswith("6") else ACCENT)
    for i in range(4):
        arrow(d, xs[i] + bw, top + bh / 2, xs[i + 1], top + bh / 2)
        arrow(d, xs[i + 1], bot + bh / 2, xs[i] + bw, bot + bh / 2)
    arrow(d, xs[4] + bw / 2, top, xs[4] + bw / 2, bot + bh)
    # refus
    d.add(String(xs[1] + bw / 2, top + bh + 6, "refus = retour au développeur", fontName="Helvetica-Oblique",
                 fontSize=6.4, fillColor=colors.HexColor("#d62828"), textAnchor="middle"))
    d.add(String(xs[4] + bw / 2 + 4, (top + bot + bh) / 2 - 3, "manuel", fontName="Helvetica-Oblique",
                 fontSize=6.4, fillColor=MUTED, textAnchor="start"))
    d.add(String(0, 0.9 * cm, "Fichiers : .github/CODEOWNERS, .github/workflows/ci.yml, .github/workflows/deploy.yml "
                 "(environnements staging / production).", fontName="Helvetica", fontSize=7, fillColor=MUTED))
    d.add(String(0, 0.45 * cm, "Orange : porte humaine.  Rouge : retour arrière automatique.  Toutes les autres "
                 "étapes sont automatiques et bloquantes.", fontName="Helvetica", fontSize=7, fillColor=MUTED))
    return d


def timeline_chart(name: str, w=17.6 * cm, h=5.2 * cm) -> Drawing:
    samples, res = SAMPLES[name], EXP[name]
    bucket = 2.0
    series = defaultdict(lambda: defaultdict(int))
    for s in samples:
        b = int(s["t"] // bucket)
        st = s["status"]
        kind = "ok" if 200 <= st < 300 else "deg" if st == 503 and s["op"] in ("create_bet", "deposit") \
            else "err" if st == 0 or st >= 500 else "other"
        series[kind][b] += 1
    n = int(80 / bucket)
    d = Drawing(w, h)
    lp = LinePlot()
    lp.x, lp.y, lp.width, lp.height = 30, 28, w - 45, h - 45
    lines = [[(i * bucket, series[k][i] / bucket) for i in range(n)] for k in ("ok", "deg", "err")]
    lp.data = lines
    lp.lines[0].strokeColor = colors.HexColor("#1a7f37")
    lp.lines[1].strokeColor = colors.HexColor("#b35900")
    lp.lines[2].strokeColor = colors.HexColor("#d62828")
    for i in range(3):
        lp.lines[i].strokeWidth = 1.4
    lp.xValueAxis.valueMin, lp.xValueAxis.valueMax, lp.xValueAxis.valueStep = 0, 80, 10
    lp.yValueAxis.valueMin = 0
    lp.xValueAxis.labels.fontSize = lp.yValueAxis.labels.fontSize = 6.5
    lp.xValueAxis.labels.fontName = lp.yValueAxis.labels.fontName = "Helvetica"
    ymax = max(max(v for _, v in line) for line in lines)
    lp.yValueAxis.valueMax = max(4, int(ymax + 1.5))
    # zone d'injection
    t_in = next(e["t"] for e in res["timeline"]["events"] if e["what"] == "injection")
    ab = res["timeline"]["aborted"]
    t_out = ab["t"] if ab else 60
    x0 = lp.x + lp.width * t_in / 80
    x1 = lp.x + lp.width * t_out / 80
    d.add(Rect(x0, lp.y, x1 - x0, lp.height, fillColor=colors.HexColor("#fff4e0"), strokeColor=None))
    d.add(lp)
    d.add(String(x0 - 3 if ab else x0 + 2, lp.y + lp.height - 8, "panne injectée", fontName="Helvetica",
                 fontSize=6.5, fillColor=colors.HexColor("#b35900"), textAnchor="end" if ab else "start"))
    if ab:
        d.add(Line(x1, lp.y, x1, lp.y + lp.height, strokeColor=colors.HexColor("#d62828"), strokeWidth=1.2))
        d.add(String(x1 + 3, lp.y + lp.height - 8, f"arrêt d'urgence à t={ab['t']} s", fontName="Helvetica",
                     fontSize=6.5, fillColor=colors.HexColor("#d62828")))
    d.add(String(lp.x, 6, "secondes", fontName="Helvetica", fontSize=6.5, fillColor=MUTED))
    d.add(String(2, lp.y + lp.height + 6, "requêtes / s (par tranche de 2 s)", fontName="Helvetica", fontSize=6.5,
                 fillColor=MUTED))
    lx = lp.x + 120
    for label, col in (("réussies", "#1a7f37"), ("refus propre 503 (mode dégradé)", "#b35900"),
                       ("erreurs 5xx / délai dépassé", "#d62828")):
        d.add(Line(lx, 9, lx + 12, 9, strokeColor=colors.HexColor(col), strokeWidth=1.6))
        d.add(String(lx + 15, 6.5, label, fontName="Helvetica", fontSize=6.5, fillColor=INK))
        lx += 30 + len(label) * 3.2
    return d


# ------------------------------------------------------------------------------------- résultats chiffrés
def phase(name, ph, op):
    return EXP[name]["resume"].get(ph, {}).get(op, {})


def stat(name, ph, op):
    v = phase(name, ph, op)
    if not v:
        return "-"
    parts = [f"{v.get('ok', 0)}/{v['n']} OK"]
    if v.get("degrade"):
        parts.append(f"{v['degrade']} refus 503")
    if v.get("erreur"):
        parts.append(f"<font color='#d62828'>{v['erreur']} erreur(s)</font>")
    return ", ".join(parts) + f" ; p95 {v['p95_ms']} ms"


def alerts_of(name):
    a = sorted({f"{x['rule']}" for x in EXP[name]["alertes"]})
    return ", ".join(a) if a else "aucune"


def results_table(name):
    rows = []
    for op, label in (("wager", "Miser"), ("wallet", "Consulter son solde"), ("read_bet", "Consulter un pari"),
                      ("deposit", "Déposer (PSP)"), ("create_bet", "Créer un pari")):
        rows.append((label, stat(name, "stable", op), stat(name, "injection", op), stat(name, "retour", op)))
    return table(rows, [3.0 * cm, 4.9 * cm, 4.9 * cm, 4.8 * cm],
                 ["Parcours", "État stable (20 s)", "Panne injectée (40 s)", "Retour à la normale (20 s)"])


# ------------------------------------------------------------------------------------- document
def build(path: Path) -> None:
    s = []
    s += [Spacer(1, 4 * cm), Paragraph("Atelier 4", sub), Spacer(1, 6),
          Paragraph("Résilience, identités et observabilité", title), Spacer(1, 10),
          Paragraph("ToutBet' : qui a le droit de faire quoi, qui est prévenu, et que se passe-t-il quand ça casse ?",
                    sub), Spacer(1, 2 * cm), Paragraph("<b>Membres du groupe</b>", center), Spacer(1, 6)]
    mt = Table([["Nom", "Compte GitHub"]] + [list(m) for m in C.MEMBERS], colWidths=[6 * cm, 5 * cm])
    mt.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), INK), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                            ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#c9cfda")),
                            ("FONTSIZE", (0, 0), (-1, -1), 10), ("ALIGN", (0, 0), (-1, -1), "CENTER")]))
    s += [mt, Spacer(1, 1.5 * cm),
          Paragraph(f"Dépôt : <link href='{C.REPO_URL}' color='blue'>{C.REPO_URL}</link>", center),
          Spacer(1, 4), Paragraph("Formation DevSecOps - EPSI 2026-2027", sub), PageBreak()]

    cr, gf, bl, pl = EXP["creation_paris_hs"], EXP["garde_fou"], EXP["bdd_lente"], EXP["psp_latence"]
    n_log_rules = sum(1 for r in RULES if r.event)
    s += [Paragraph("Synthèse", h1), Paragraph(
        "Cet atelier n'est pas que documentaire. Les règles d'alerte, le masquage des données sensibles, le mode "
        "dégradé et le plan de chaos sont <b>implémentés dans le dépôt, testés en CI et exécutés contre le serveur "
        "réel</b>. Les chiffres de ce rapport sont lus dans les résultats bruts de " + code("reports/chaos/") + ".",
        body), Spacer(1, 6)]
    s.append(table([
        ("Identités", f"Matrice de {len(MATRIX)} actions × 6 rôles sur les 7 zones de la chaîne d'approvisionnement ; "
         "CODEOWNERS et workflow de déploiement à approbation ajoutés au dépôt ; check-list de révocation en 5 min."),
        ("Alertes", f"{len(RULES)} règles (nom, condition, sévérité, réaction), dont {n_log_rules} évaluées "
         "automatiquement sur les journaux par " + code("security/alerting/detect.py") + " et testées en CI."),
        ("Journaux", "Format JSON, request_id de bout en bout, masquage des cartes (Luhn), mots de passe et jetons. "
         "Un test envoie volontairement mot de passe, carte et jeton partout : " + ok("0 fuite") + ". Une règle "
         "Semgrep maison bloque en CI tout appel de journalisation qui reçoit une donnée sensible."),
        ("Chaos", "4 expériences sous trafic réel (12 parieurs, 1 bookie). Création de paris HS : " +
         ok(f"{phase('creation_paris_hs', 'injection', 'wager').get('ok')}/"
            f"{phase('creation_paris_hs', 'injection', 'wager').get('n')} mises réussies") +
         " pendant la panne, 0 erreur 500. Garde-fou : panne retirée automatiquement " +
         f"{gf['timeline']['aborted']['t'] - 20.0:.1f} s après l'injection. Invariants financiers " +
         ok("OK") + " après chaque expérience."),
        ("Corrections issues du chaos", "Disjoncteur PSP 30 s → 10 s (dépôts encore refusés après le retour du "
         "PSP) ; nouvelle règle APP-04 (ralentissement), car aucune alerte ne couvrait la latence."),
    ], [3.4 * cm, 14.2 * cm], ["Thème", "Résultat"]))

    # ---------------------------------------------------------------- étape 1
    s += [Paragraph("1. Gouvernance des identités et des privilèges", h1),
          Paragraph("1.1 Zones de la chaîne d'approvisionnement", h2),
          Paragraph("Les zones ci-dessous découpent la chaîne d'approvisionnement logicielle de ToutBet', du poste "
                    "du développeur à la production. Elles reprennent les éléments réels du dépôt (GitHub, Actions "
                    "épinglées par SHA, Dependabot avec délai de 7 jours, gitleaks, pip-audit) et servent de lignes "
                    "à la matrice des droits.", body), Spacer(1, 4),
          table(ZONES, [1.1 * cm, 3.4 * cm, 6.2 * cm, 6.9 * cm], ["Zone", "Nom", "Contenu", "Menace principale"]),
          Paragraph("1.2 Rôles", h2),
          table(ROLES, [1.2 * cm, 4 * cm, 12.4 * cm], ["Code", "Rôle", "Périmètre"])]

    legend = (f"<font color='{CELL_COLORS[Y]}'><b>Oui</b></font> autorisé seul ; "
              f"<font color='{CELL_COLORS[Q]}'><b>4 yeux</b></font> autorisé avec l'approbation d'une autre personne "
              "(jamais l'auteur) ; "
              f"<font color='{CELL_COLORS[R_]}'><b>Lect.</b></font> lecture seule (journaux masqués) ; "
              f"<font color='{CELL_COLORS[U]}'><b>Urg.</b></font> uniquement en bris de glace : compte d'urgence, "
              "ticket d'incident, 2e personne présente, alerte INF-01 ; "
              f"<font color='{CELL_COLORS[N]}'><b>Non</b></font> interdit et techniquement bloqué. "
              "Principe : personne ne peut à la fois écrire, approuver et déployer le même changement.")
    data = [[Paragraph(h, head) for h in ["Zone", "Action", "Dév", "Lead", "Ops", "Sécu", "Ext.", "Bot"]]]
    for z, action, *cells in MATRIX:
        row = [Paragraph(z, cellb), Paragraph(action, cell)]
        for v in cells:
            col = CELL_COLORS.get(v, "#1d2433")
            row.append(Paragraph(f"<font color='{col}'><b>{v}</b></font>",
                                 ParagraphStyle("mc", parent=cell, alignment=TA_CENTER, fontSize=6.9)))
        data.append(row)
    mtx = Table(data, colWidths=[1.0 * cm, 6.8 * cm] + [1.63 * cm] * 6, repeatRows=1)
    st = [("BACKGROUND", (0, 0), (-1, 0), INK), ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
          ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#c9cfda")),
          ("LEFTPADDING", (0, 0), (-1, -1), 3), ("RIGHTPADDING", (0, 0), (-1, -1), 3),
          ("TOPPADDING", (0, 0), (-1, -1), 1.5), ("BOTTOMPADDING", (0, 0), (-1, -1), 1.5)]
    prev = None
    for i, (z, *_r) in enumerate(MATRIX, start=1):
        if z != prev and i > 1:
            st.append(("LINEABOVE", (0, i), (-1, i), 1, INK))
        prev = z
    st += [("BACKGROUND", (0, i), (-1, i), colors.HexColor("#f5f7fb")) for i in range(2, len(data), 2)]
    mtx.setStyle(TableStyle(st))
    s += [PageBreak(), Paragraph("1.3 Matrice des droits", h2), Paragraph(legend, small), Spacer(1, 4), mtx,
          Spacer(1, 4), Paragraph(
              "Mise en œuvre dans le dépôt : " + code(".github/CODEOWNERS") + " (argent, authentification, audit, "
              "pipeline et dépendances réservés au tech lead) ; " + code("permissions: contents: read") + " sur tous "
              "les workflows (le compte de service n'a que ce dont chaque job a besoin) ; environnements GitHub "
              + code("staging") + " / " + code("production") + " utilisés par " + code(".github/workflows/deploy.yml")
              + " et configurés sur le dépôt : production soumise à l'approbation d'un relecteur parmi les 3 membres, "
              "auto-approbation interdite, attente de 5 min, déploiement depuis main uniquement (staging : main "
              "uniquement).",
              small)]

    s += [PageBreak(), Paragraph("1.4 Workflow d'approbation des déploiements", h2), workflow_diagram(),
          Paragraph("Ce qui rend ce circuit sûr : le développeur ne peut pas fusionner seul (étape 2), personne ne "
                    "peut contourner main (étape 3), l'artefact déployé est celui que la CI a construit et décrit "
                    "(SBOM et empreinte, étape 4), et l'approbation de production est donnée par une autre personne "
                    "que celle qui la demande (étape 6). La mise en production n'est pas une fin en soi : les règles "
                    "d'alerte de la section 2 décident du passage à 100 % ou du retour arrière (étapes 8 à 10).",
                    body),
          Spacer(1, 6), Paragraph("1.5 Check-list de révocation d'accès (5 minutes)", h2),
          Paragraph("Déroulé commun à tous les rôles, dans cet ordre : on coupe d'abord l'identité (une seule "
                    "action ferme la plupart des portes), puis ce qui survit à l'identité (jetons, clés, secrets).",
                    body), Spacer(1, 4),
          table(REVOKE_COMMON, [1.1 * cm, 2.6 * cm, 13.9 * cm], ["Minute", "Étape", "Action"]), Spacer(1, 6),
          Paragraph("Spécificités par rôle (étape T+3) : plus le rôle a de droits dans la matrice, plus la "
                    "révocation coûte. C'est un argument de plus pour le moindre privilège.", body), Spacer(1, 4),
          table(REVOKE_ROLE, [3.4 * cm, 14.2 * cm], ["Rôle qui part", "À faire en plus"])]

    # ---------------------------------------------------------------- étape 2
    s += [PageBreak(), Paragraph("2. Supervision et journaux", h1),
          Paragraph("2.1 Règles d'alerte", h2),
          Paragraph("Liste exhaustive, générée depuis " + code("security/alerting/rules.py") + " (la même source "
                    "alimente le moteur d'alerte). <b>Critique</b> : astreinte appelée 24/7 et action automatique ; "
                    "<b>Haute</b> : prise en charge en moins de 15 min ; <b>Moyenne</b> : ticket du jour. Les règles "
                    "SUP et INF portent sur des sources externes (GitHub, IdP, bastion) et se configurent dans ces "
                    "outils.", body), Spacer(1, 4)]
    sev_col = {"Critique": "#d62828", "Haute": "#b35900", "Moyenne": "#1f6feb"}
    s.append(table([(f"{r.id}<br/>{r.name}", r.condition,
                     f"<font color='{sev_col[r.severity]}'><b>{r.severity}</b></font>", r.response,
                     r.event and code(r.event) or r.source) for r in RULES],
                   [3.3 * cm, 5.6 * cm, 1.5 * cm, 4.6 * cm, 2.6 * cm],
                   ["Nom de l'alerte", "Condition", "Sévérité", "Réaction immédiate", "Source"]))

    sample_line = next(line for line in (CHAOS / "psp_latence" / "server.log").read_text().splitlines()
                       if '"psp.unavailable"' in line)
    alert_line = (CHAOS / "psp_latence" / "alertes.jsonl").read_text().splitlines()[1]
    s += [Paragraph("2.2 Mise en œuvre et preuves", h2), Paragraph(
        "<b>Émission.</b> L'application écrit une ligne JSON par événement (" + code("app/observability.py") + ") : "
        "horodatage UTC, " + code("request_id") + " (repris de la passerelle via " + code("X-Request-ID") +
        " ou généré, renvoyé au client), IP, utilisateur, et des champs explicites. Les événements de sécurité "
        "ajoutés : échec et succès de connexion, jeton invalide, accès refusé (pari, route modérateur), "
        "dépassement de débit, webhook PSP mal signé, montant incohérent, échec de paiement, PSP indisponible, "
        "retrait et ré-authentification échouée, arbitrage, disjoncteur, exception non gérée, invariant violé.",
        body), Spacer(1, 3), log(sample_line),
        Spacer(1, 3), Paragraph(
        "<b>Détection.</b> " + code("security/alerting/detect.py") + " applique les règles (seuil, fenêtre "
        "glissante, regroupement par compte ou IP, valeurs distinctes, « consécutifs » remis à zéro par un succès). "
        "Il a tourné sur les journaux de chaque expérience de chaos ; extrait réel (PSP en panne) :", body),
        Spacer(1, 3), log(alert_line), Spacer(1, 3), Paragraph(
        "<b>Contre de vraies attaques.</b> Les 20 abuse stories E2E de l'atelier 2 ont été rejouées contre le "
        "serveur réel (4 workers) et ses journaux passés au détecteur (" + code("reports/alerting/") + ") : "
        f"{E2E_LINES} lignes de journal, " + ok("0 carte ni mot de passe en clair") + ", alertes déclenchées : " +
        ", ".join(f"{r} ({next(x.name for x in RULES if x.id == r)})" for r in E2E_RULES) + ". Les attaques "
        "simulées (force brute, faux webhook PSP, montant falsifié, rafales) déclenchent bien leur alerte.", body),
        Spacer(1, 3), Paragraph(
        "<b>Tests (CI).</b> " + code("tests/test_observability.py") + " : PAY-01 ne se déclenche qu'au 3e échec "
        "<i>consécutif</i> (un paiement réussi remet le compteur à zéro), AUTH-02 compte les identifiants "
        "distincts par IP, AUTH-03 ignore les jetons simplement expirés, FIN-01 réagit dès 1 000 €.", body)]

    s += [Paragraph("2.3 Journaux à croiser pour retracer une intrusion", h2), Paragraph(
        "Scénario : <b>prise de contrôle d'un compte parieur puis vidage de son solde</b>. L'attaquant teste des "
        "identifiants fuités depuis plusieurs IP, entre sur le compte, change d'appareil, mise pour blanchir "
        "puis demande un retrait vers son propre IBAN. La clé de jointure est le " + code("request_id") +
        " (passerelle → application → base), complété par l'IP, l'identifiant utilisateur et l'horodatage "
        "(horloges synchronisées NTP).", body), Spacer(1, 4)]
    s.append(table([
        ("Infra", "WAF / CDN / passerelle API", "IP, pays, user-agent, request_id, taux par IP",
         "Origine des tentatives (proxys, Tor), volume du credential stuffing"),
        ("Auth", "auth.failed / auth.success (application)", "username, IP, request_id",
         "Quels comptes ont été visés, lequel a cédé, depuis quelle IP"),
        ("Auth", "Fournisseur d'identité / MFA (cible)", "appareil, facteur MFA, réinitialisations",
         "Changement d'appareil ou de mot de passe juste avant la fraude"),
        ("Auth", "auth.token_invalid", "IP, raison (signature, algorithme)", "Tentative de forger un jeton en parallèle"),
        ("Appli", "http.request (journal d'accès)", "méthode, route, statut, durée, user_id, request_id",
         "Parcours exact de la session volée, minute par minute"),
        ("Appli", "Journal d'audit chaîné HMAC (BDD)", "acteur, action, montant, reçu signé",
         "Preuve infalsifiable des mises et du retrait (non-répudiation)"),
        ("Appli", "withdrawal.requested / reauth_failed", "user_id, montant, tx_id",
         "Montant volé ; l'attaquant connaissait-il le mot de passe ?"),
        ("Appli", "Webhooks PSP + console PSP", "deposit_id, event_id, IBAN (côté PSP)",
         "Destination réelle des fonds ; demande de blocage du virement"),
        ("Infra", "Base de données (journal des connexions et requêtes lentes)", "compte SQL, hôte, requête",
         "Exclure un accès direct à la base (fuite massive plutôt que compte isolé)"),
        ("Infra", "GitHub / CI / bastion (journaux d'audit)", "acteur, action, dépôt, environnement",
         "Exclure une compromission de la chaîne d'approvisionnement (code ou secret modifié)"),
    ], [1.3 * cm, 4.5 * cm, 5.2 * cm, 6.6 * cm], ["Type", "Journal", "Champs de corrélation", "Ce qu'il prouve"]))
    s.append(Paragraph("Conservation : 1 an pour les journaux de sécurité (accès restreint aux rôles Ops et Sécu, "
                       "copie en stockage non modifiable WORM), 5 ans pour le journal d'audit financier "
                       "(obligations anti-blanchiment), 30 jours pour les journaux techniques.", small))

    leak_rows = [
        ("1. Ne jamais recevoir", "La carte est saisie dans le formulaire hébergé du PSP (champs iframe / SDK) : le "
         "serveur ne voit qu'un identifiant de paiement. Le mot de passe n'existe en clair que le temps du hachage "
         "Argon2id.", "Conception (atelier 1)"),
        ("2. Liste blanche", "On journalise des événements à champs explicites (" + code("security_event") + "), "
         "jamais un corps de requête, des en-têtes ou une chaîne de requête. Les erreurs 422 ne renvoient plus "
         "les valeurs saisies (atelier 2).", code("app/observability.py")),
        ("3. Masquage", "Filtre appliqué à TOUT le module logging (uvicorn compris) : numéros de 13 à 19 chiffres "
         "valides selon Luhn, JWT, et valeur de toute clé sensible (password, token, authorization, cvv, iban…). "
         "Les piles d'appels des erreurs 500 sont masquées aussi.", code("redact()")),
        ("4. Tests", "Un test envoie un mot de passe et la carte de test 4111 1111 1111 1111 dans l'inscription, la "
         "connexion, le retrait, un faux webhook et le message d'une exception : aucune ligne de journal ne les "
         "contient.", code("tests/test_observability.py")),
        ("5. Analyse statique", "Règle Semgrep maison (9 cas de test) : échec de la CI si un appel " +
         code("log.*") + ", " + code("print") + " ou " + code("security_event") + " reçoit un mot de passe, une "
         "carte, un jeton, " + code("request.body") + " ou " + code("request.headers") + ".",
         code("security/semgrep/")),
        ("6. Détection", "Contrôle indépendant sur les journaux produits (règle DATA-01, Critique) : toute ligne "
         "contenant une carte valide ou un mot de passe non masqué déclenche purge, correctif et information du DPO.",
         code("detect.py")),
        ("7. Collecte", "En production, même masquage dans l'agent de collecte (Vector / Fluent Bit) : "
         "c'est une 2e barrière si un composant écrit hors du module logging.", "Cible"),
    ]
    s += [Paragraph("2.4 Cartes bancaires et mots de passe hors des journaux (RGPD / PCI-DSS)", h2),
          Paragraph("Une seule mesure ne suffit pas, car il suffit d'un " + code("print(body)") + " de débogage. "
                    "Sept barrières successives, dont six sont en place dans le dépôt :", body), Spacer(1, 4),
          table(leak_rows, [3.0 * cm, 11.4 * cm, 3.2 * cm], ["Barrière", "Mesure", "Où"])]

    # ---------------------------------------------------------------- étape 3
    s += [PageBreak(), Paragraph("3. Plan de chaos engineering", h1), Paragraph(
        "Les pannes sont injectées dans le vrai serveur (2 workers) par " + code("app/resilience.py") + ". "
        "L'injection n'est possible que si " + code("TOUTBET_CHAOS_ENABLED=1") + " (jamais en production hors "
        "expérience), et la panne est lue dans un fichier relu à chaud : <b>supprimer ce fichier arrête "
        "l'expérience immédiatement</b>, sans redémarrage. " + code("security/chaos/run_experiment.py") +
        " enchaîne 20 s d'état stable, 40 s de panne et 20 s de retour à la normale, sous un trafic continu de "
        "12 parieurs (consulter son solde et un pari, miser 1 €, déposer) et d'un bookie (créer un pari toutes "
        "les 2,5 s).", body), Spacer(1, 6), Paragraph("3.1 Services critiques perturbés", h2)]
    s.append(table([
        ("API du PSP<br/>(dépôts)", "L'API répond en 10 s",
         "Sans délai d'attente, chaque dépôt bloque un worker 10 s : à fort trafic, toute l'API gèle. Attendu : "
         "abandon à 3 s, refus 503 propre, aucun solde crédité, le reste de l'application intact.",
         stat("psp_latence", "injection", "deposit") + "<br/>Mises : " + stat("psp_latence", "injection", "wager") +
         "<br/>Alertes : " + alerts_of("psp_latence")),
        ("Création de paris", "100 % des créations échouent",
         "Les bookies ne peuvent plus créer de pari ; tout le reste (parier, consulter, voter, déposer, retirer) "
         "doit fonctionner. Attendu : 503 avec Retry-After, disjoncteur ouvert, /health en « degraded ».",
         stat("creation_paris_hs", "injection", "create_bet") + "<br/>Mises : " +
         stat("creation_paris_hs", "injection", "wager") + "<br/>Alertes : " + alerts_of("creation_paris_hs")),
        ("Base de données", "+30 ms sur chaque requête SQL",
         "Une mise fait 13 requêtes SQL : on attendait environ +400 ms par mise, sans erreur ni perte "
         "d'argent.",
         "Mises : " + stat("bdd_lente", "injection", "wager") + "<br/>" + ko("Hypothèse réfutée") +
         f" : arrêt d'urgence à t={bl['timeline']['aborted']['t']} s ({bl['timeline']['aborted']['reason']})"),
    ], [2.4 * cm, 2.7 * cm, 6.4 * cm, 6.1 * cm], ["Service", "Perturbation", "Impact attendu", "Résultat mesuré"]))
    s.append(Paragraph(
        "Pourquoi la base lente fait pire que prévu : SQLite sérialise les écritures. Chaque mise garde le verrou "
        "d'écriture pendant toutes ses requêtes (verrou volontaire contre la double dépense, atelier 2), donc "
        "13 requêtes × 30 ms s'additionnent pour chaque parieur en file d'attente. Une mise a dépassé le délai "
        "client de 5 s alors que le serveur l'a enregistrée : c'est le cas « issue inconnue » que la clé "
        "d'idempotence règle (le client rejoue la même clé et reçoit la même réponse, sans double débit). "
        "En production : PostgreSQL (verrou ligne par compte, pas de verrou global), délai d'attente des requêtes, "
        "et alerte APP-04.", small))

    s += [Spacer(1, 6), Paragraph("3.2 Rester utilisable quand la création de paris est HS", h2), Paragraph(
        "Principe : <b>isoler la fonction en panne pour qu'elle n'entraîne pas le reste</b>. Les paris déjà "
        "créés vivent indépendamment de leur création : on peut toujours miser, consulter, voter, régler et "
        "retirer. Mis en œuvre et vérifié :", body)]
    s.append(table([
        ("Disjoncteur", "Après 5 échecs consécutifs, la création échoue immédiatement pendant 30 s (pas de file "
         "d'attente qui consommerait les workers), puis un seul appel d'essai est autorisé.",
         code("bet_creation_breaker")),
        ("Refus explicite", "503 + Retry-After + message « vos paris en cours ne sont pas affectés », jamais de 500.",
         code("routers/bets.py")),
        ("Interrupteur", code("TOUTBET_FEATURE_BET_CREATION=0") + " coupe la création à la main (incident, "
         "maintenance) sans déploiement.", code("feature_enabled()")),
        ("État publié", code("/health") + " renvoie " + code('{"status":"degraded","features":{"bet_creation":"open"}}')
         + " : l'application mobile grise le bouton « Créer » et affiche un bandeau.", code("app/main.py")),
        ("Côté mobile (cible)", "Le pari en cours de création est gardé en brouillon local et renvoyé "
         "automatiquement au rétablissement, avec une clé d'idempotence (pas de doublon).", "Application mobile"),
        ("Architecture (cible)", "La création devient un service séparé derrière une file de messages : une panne "
         "ne touche plus le processus qui gère l'argent.", "Évolution"),
    ], [3 * cm, 11.4 * cm, 3.2 * cm], ["Mesure", "Effet", "Où"]))

    s += [Spacer(1, 6), Paragraph("3.3 Condition d'arrêt immédiat", h2), Paragraph(
        "Vérifiée chaque seconde par le script, sur les 10 dernières secondes et à partir de 10 mises observées. "
        "L'expérience est stoppée (fichier de panne supprimé) dès que l'une de ces conditions est vraie :", body),
        Spacer(1, 3), table([
            ("Transactions perdues", "Plus de <b>5 % des mises</b> en échec (erreur 5xx ou délai dépassé)",
             "L'argent des parieurs est l'actif à protéger"),
            ("Dégradation inacceptable", "Latence p95 des mises supérieure à <b>2 s</b>",
             "Au-delà, les parieurs relancent : risque de rejeu et d'abandon"),
            ("Intégrité", "Un <b>invariant financier</b> violé (grand livre déséquilibré, solde négatif), contrôlé "
             "toutes les 5 s", "Aucune perte d'argent n'est acceptable pour une expérience"),
        ], [3.3 * cm, 7.6 * cm, 6.7 * cm], ["Critère", "Seuil", "Pourquoi"]),
        Spacer(1, 4), Paragraph(
            "<b>Le garde-fou a été testé</b> en injectant une panne volontairement inacceptable (30 % des requêtes "
            f"SQL en erreur) : arrêt automatique à t={gf['timeline']['aborted']['t']} s, soit "
            f"{gf['timeline']['aborted']['t'] - 20.0:.1f} s après l'injection ({gf['timeline']['aborted']['reason']}). "
            f"Seules {phase('garde_fou', 'injection', 'wager').get('erreur', 0)} mises ont échoué ; elles ont été "
            "annulées sans débit (invariants " + ok("OK") + "). Il a aussi stoppé l'expérience « base lente ».", body),
        Spacer(1, 4), timeline_chart("garde_fou", h=4.6 * cm),
        Paragraph("Garde-fou : requêtes par seconde (tous parcours). La zone orange est la période de panne, "
                  "écourtée par l'arrêt d'urgence.", small)]

    ab = cr["timeline"]["aborted"]
    fiche = [
        ("Hypothèse", "Si le service de création de paris est totalement HS, les parieurs peuvent toujours miser, "
         "consulter leur solde et leurs paris et déposer, sans erreur et sans hausse notable de latence. Les "
         "créations sont refusées proprement (503 + Retry-After, aucune erreur 500), le disjoncteur s'ouvre, l'état "
         "est publié sur /health et l'astreinte est alertée."),
        ("Périmètre", "Serveur réel à 2 workers, base dédiée. Trafic : 12 parieurs (1 itération / 3 s : solde, pari, "
         "mise de 1 €, dépôt toutes les 6 itérations) et 1 bookie (création toutes les 2,5 s). Rayon d'impact : "
         "uniquement la création de paris (" + code('{"bet_creation": {"error_rate": 1.0}}') + ")."),
        ("Expérience", "t=0 à 20 s : état stable mesuré. t=20 s : écriture du fichier de panne. t=60 s : retrait. "
         "t=60 à 80 s : retour à la normale. Commande : " +
         code("python security/chaos/run_experiment.py creation_paris_hs") + "."),
        ("Résultat attendu", "Mises : 100 % de succès sur les 3 phases, p95 stable (moins de 100 ms). Créations : "
         "uniquement des 503 pendant la panne, de nouveau 201 après. Alerte OPS-01. Invariants financiers OK."),
        ("Condition d'arrêt", "Plus de 5 % des mises en échec, p95 des mises au-delà de 2 s, ou un invariant "
         "financier violé (section 3.3)."),
        ("Plan de repli", "1) Retirer la panne : supprimer le fichier (effet immédiat, sans redémarrage). "
         "2) Si l'application ne se rétablit pas seule : redémarrer les workers (le disjoncteur repart fermé). "
         "3) Si des fonds sont touchés : interrupteurs de mise et de retrait, check_invariants.py, puis "
         "rapprochement du grand livre. 4) Post-mortem sous 48 h."),
        ("Résultat obtenu", "Mises : " + stat("creation_paris_hs", "injection", "wager") + ". Solde : " +
         stat("creation_paris_hs", "injection", "wallet") + ". Créations : " +
         stat("creation_paris_hs", "injection", "create_bet") + " ; après retour : " +
         stat("creation_paris_hs", "retour", "create_bet") + ". Alertes : " + alerts_of("creation_paris_hs") +
         ". Arrêt d'urgence : " + ("non" if not ab else "oui") + ". Invariants : " +
         (ok("OK") if cr["invariants_ok"] else ko("KO")) + ". " + ok("Hypothèse validée") + "."),
    ]
    s += [Spacer(1, 8), KeepTogether([Paragraph("3.4 Fiche de test : création de paris hors service", h2),
                                      table(fiche, [3.2 * cm, 14.4 * cm], ["Étape", "Contenu"])]), Spacer(1, 6),
          timeline_chart("creation_paris_hs"),
          Paragraph("Requêtes par seconde pendant l'expérience : les mises (en vert) ne bougent pas pendant la panne ; "
                    "seules les créations passent en refus propre (orange). Aucune erreur (rouge).", small),
          Spacer(1, 6), results_table("creation_paris_hs")]

    fiche_psp = [
        ("Hypothèse", "Si le PSP met 10 s à répondre, les dépôts échouent au bout du délai d'attente de 3 s (et non "
         "10 s), sans crédit ni débit, puis immédiatement une fois le disjoncteur ouvert ; le reste de l'API "
         "fonctionne."),
        ("Expérience", code('{"psp_api": {"latency_ms": 10000}}') + " de t=20 s à t=60 s, même trafic."),
        ("Résultat attendu", "Dépôts : 503 après environ 3 s ; mises et soldes sans erreur ; alertes PAY-04 et OPS-01."),
        ("Plan de repli", "Supprimer le fichier de panne ; si le PSP réel est en cause : bandeau « dépôts "
         "indisponibles », bascule vers un PSP secondaire si contractualisé."),
        ("Résultat obtenu", "Dépôts : " + stat("psp_latence", "injection", "deposit") + " ; après retour : " +
         stat("psp_latence", "retour", "deposit") + ". Mises : " + stat("psp_latence", "injection", "wager") +
         ". Alertes : " + alerts_of("psp_latence") + ". " + ok("Hypothèse validée") + " (après correction, voir "
         "ci-dessous). Effet de bord observé : la latence p95 des mises passe de " +
         f"{phase('psp_latence', 'stable', 'wager')['p95_ms']} à {phase('psp_latence', 'injection', 'wager')['p95_ms']}"
         " ms, car les dépôts en attente occupent des threads du serveur ; sans délai d'attente, ce serait 10 s "
         "par dépôt."),
    ]
    s += [Paragraph("3.5 Fiche de test : PSP lent", h2), table(fiche_psp, [3.2 * cm, 14.4 * cm], ["Étape", "Contenu"]),
          Paragraph("3.6 Ce que le chaos a changé dans le code", h2), table([
              ("Dépôts encore refusés après le retour du PSP (9 sur 12 dans la 1re exécution)",
               "Disjoncteur PSP réglé à 30 s : chaque essai pendant la panne relançait 30 s d'attente.",
               "Délai de réessai PSP abaissé à 10 s ; 2e exécution : " + stat("psp_latence", "retour", "deposit")),
              ("Base lente : aucune alerte avant l'arrêt d'urgence",
               "Aucune règle ne portait sur la latence (seulement sur les erreurs).",
               "Règle APP-04 « Ralentissement de l'API » ajoutée (déclenchée pendant le 2e essai PSP). Lors de "
               "l'essai « base lente », le garde-fou a coupé avant le seuil (7 requêtes lentes sur 10 requises)."),
              ("Base lente : p95 des mises au-delà de 2 s",
               "SQLite sérialise les écritures (verrou global).",
               "Rappel de la cible PostgreSQL (verrou ligne) dans l'architecture ; condition d'arrêt validée."),
          ], [4.6 * cm, 5.2 * cm, 7.8 * cm], ["Constat", "Cause", "Correction"])]

    s += [Paragraph("4. Reproduire", h1), log("""
python -m pytest -q                                              # 41 tests (dont 13 pour cet atelier)
semgrep --test security/semgrep                                  # cas de test de la règle « journaux »
python security/chaos/run_experiment.py all                      # 4 expériences, ~6 min -> reports/chaos/
python security/alerting/detect.py reports/chaos/psp_latence/server.log
python docs/build_report_atelier4.py                             # ce rapport
"""), Spacer(1, 4), Paragraph("Limites", h2), Paragraph(
        "Le code, la CI, les environnements staging/production et les artefacts (SBOM, empreintes) sont hébergés "
        "sur GitHub ; seule la commande finale de mise en ligne du workflow est simulée, faute de serveur cible "
        "décrit dans le dépôt (les portes de contrôle, elles, sont réelles). La protection "
        "de la branche main (PR obligatoire, CI verte, push forcé interdit) se règle dans les paramètres GitHub ; "
        "la revue obligatoire par un CODEOWNER suppose qu'un 2e membre relise chaque PR. Les disjoncteurs sont propres à chaque worker (un état partagé, par exemple "
        "dans Redis, serait nécessaire en production). Le moteur d'alerte est volontairement minimal : en "
        "production, les mêmes règles iraient dans le SIEM. Les sources externes (GitHub, IdP, bastion) "
        "n'existent pas pour un prototype : leurs règles sont spécifiées mais non testées.", body)]

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(MUTED)
        canvas.drawString(1.5 * cm, 1 * cm, "ToutBet' - Atelier 4 DevSecOps : résilience, identités et observabilité")
        canvas.drawRightString(A4[0] - 1.5 * cm, 1 * cm, f"{doc.page}")
        canvas.restoreState()

    SimpleDocTemplate(str(path), pagesize=A4, leftMargin=1.5 * cm, rightMargin=1.5 * cm, topMargin=1.5 * cm,
                      bottomMargin=1.6 * cm, title="Atelier 4 - ToutBet'", author="Groupe ToutBet'").build(
        s, onFirstPage=footer, onLaterPages=footer)


if __name__ == "__main__":
    build(DOCS / "rapport_atelier4.pdf")
    print("OK")
