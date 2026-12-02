"""Génère docs/rapport_atelier3.pdf (Atelier 3 : intégrité des environnements).

Usage : python docs/build_report_atelier3.py
Sources : docs/supply_chain.md (texte), .github/workflows/ci.yml (pipeline), reports/sbom/ (SBOM, pip-audit).
"""
import json
import sys
from pathlib import Path

from reportlab.graphics.shapes import Circle, Drawing, Line, Polygon, Rect, String
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

DOCS = Path(__file__).parent
ROOT = DOCS.parent
sys.path.insert(0, str(DOCS))
import build_report as R1  # noqa: E402  (fonctions de dessin du schéma de l'atelier 1)
import build_report_atelier2 as R2  # noqa: E402  (styles et tableaux du rapport de l'atelier 2)
import content as C  # noqa: E402

INK, MUTED, RED, FILL, DATA = R1.INK, R1.MUTED, R1.RED, R1.FILL, R1.DATA
GREEN = colors.HexColor("#1a7f37")
body, h1, h2, cell, sub, title, table, code, log = (R2.body, R2.h1, R2.h2, R2.cell, R2.sub, R2.title, R2.table,
                                                     R2.code, R2.log)
caption = ParagraphStyle("cap", parent=cell, textColor=MUTED, alignment=TA_CENTER)


# --------------------------------------------------------------------------------------------- schéma
def _tb(d, x, y, t):
    """Étiquette rouge d'une frontière de confiance."""
    w = len(t) * 4.3 + 6
    d.add(Rect(x - w / 2, y - 4, w, 11, fillColor=RED, strokeColor=RED))
    d.add(String(x, y - 0.5, t, fontName="Helvetica-Bold", fontSize=6.3, textAnchor="middle", fillColor=colors.white))


def _ctrl(d, x, y, t):
    """Pastille verte d'un point de contrôle sécurité."""
    d.add(Circle(x, y, 7.5, fillColor=GREEN, strokeColor=colors.white, strokeWidth=0.8))
    d.add(String(x, y - 2.3, t, fontName="Helvetica-Bold", fontSize=5.8, textAnchor="middle",
                 fillColor=colors.white))


def _line(d, x1, y1, x2, y2, color=R1.ACCENT):
    d.add(Line(x1, y1, x2, y2, strokeColor=color, strokeWidth=0.9))


def supply_chain_drawing() -> Drawing:
    d = Drawing(540, 560)
    box, arrow, zone = R1._box, R1._arrow, R1._zone

    zone(d, 2, 470, 268, 88, "Fournisseurs LLM (cloud, hors UE)")
    zone(d, 280, 470, 258, 88, "Registres publics (non maîtrisés)")
    zone(d, 2, 160, 268, 300, "Poste développeur (semi-maîtrisé)")
    zone(d, 280, 330, 258, 130, "Dépôt centralisé GitHub")
    zone(d, 280, 160, 258, 160, "Intégration continue GitHub Actions")
    zone(d, 2, 5, 536, 145, "Production")

    # Fournisseurs LLM
    box(d, 20, 482, 110, 60, "API Anthropic", ["modèle Claude", "reçoit prompt + code", "(contexte de session)"])
    box(d, 145, 482, 110, 60, "Serveurs MCP distants", ["HTTP + OAuth", "outils tiers"])
    # Registres
    box(d, 292, 482, 110, 60, "PyPI", ["fastapi, sqlalchemy,", "pyjwt, argon2-cffi...", "pip install : poste et CI"])
    box(d, 418, 482, 110, 60, "GitHub Marketplace", ["actions tierces", "checkout, setup-python"])
    # Poste développeur
    box(d, 12, 395, 78, 45, "Développeur", ["MFA GitHub"])
    box(d, 100, 380, 90, 60, "Agent Claude Code", ["CLI locale", "lit / écrit le code", "exécute le shell"])
    box(d, 200, 395, 62, 45, "IDE VS Code", ["extensions", "SonarLint"])
    box(d, 12, 300, 78, 70, "Contexte du LLM", ["code source", "CLAUDE.md", "backlog, STRIDE", "prompts"], fill=DATA)
    box(d, 100, 300, 90, 55, "Serveurs MCP locaux", ["stdio", "(ex. Semgrep MCP)"])
    box(d, 180, 200, 82, 70, "Dépôt Git local", ["hook pre-commit", "gitleaks", "commits signés"])
    box(d, 12, 200, 78, 55, ".env local", ["secrets de dev", "ignoré par git", "jamais lu par l'agent"], fill=DATA)
    # GitHub
    box(d, 290, 375, 140, 70, "Dépôt GitHub",
        ["mael-bourdin/toutbet-devsecops", "branche main protégée", "revue de PR obligatoire", "CODEOWNERS sur .github/"])
    box(d, 455, 405, 75, 40, "Dependabot", ["délai 7 jours"])
    box(d, 455, 340, 75, 50, "GitHub Secrets", ["par environnement", "(aucun pour la CI)"], fill=DATA)
    # CI
    box(d, 290, 170, 240, 125, "Runner éphémère ubuntu-latest",
        ["permissions: contents read, actions épinglées par SHA", "", "tests : pytest (user + abuse stories)",
         "e2e : uvicorn 4 workers + 20 abuse stories en HTTP", "SAST : bandit ; SCA : pip-audit + Semgrep",
         "secrets : gitleaks (historique complet)", "secrets de test éphémères (openssl rand)"])
    # Production
    box(d, 300, 25, 115, 90, "Registre d'images", ["image signée (cosign)", "SBOM CycloneDX joint",
                                                   "empreinte SHA-256"], fill=DATA)
    box(d, 160, 25, 115, 90, "Serveur FastAPI", ["identité de service", "secrets en variables", "d'environnement",
                                                 "refus de démarrer", "sans secret"])
    box(d, 12, 25, 120, 90, "Coffre de secrets / KMS", ["Vault / Secret Manager", "accès OIDC, lecture seule",
                                                         "rotation 90 jours", "journal des accès"], fill=DATA)
    box(d, 430, 25, 98, 90, "Approbation", ["environnement GitHub", "production : relecteur", "obligatoire,",
                                             "pas d'auto-validation"])

    # Flux du poste développeur
    arrow(d, 90, 418, 100, 418)
    arrow(d, 90, 335, 100, 390, dy=0)
    arrow(d, 145, 355, 145, 380, both=True)
    arrow(d, 170, 380, 205, 270)
    arrow(d, 231, 395, 231, 270)
    # Frontière LLM
    arrow(d, 135, 440, 75, 482, both=True)
    arrow(d, 170, 440, 200, 482, both=True)
    # Poste -> dépôt
    arrow(d, 262, 250, 290, 385, dy=0)
    # Registres -> CI (point de convergence)
    _line(d, 347, 482, 442, 466)
    _line(d, 473, 482, 442, 466)
    arrow(d, 442, 466, 442, 295)
    # GitHub -> CI
    arrow(d, 455, 425, 430, 425)
    arrow(d, 360, 375, 360, 295)
    arrow(d, 492, 340, 492, 295)
    # CI -> production
    arrow(d, 357, 170, 357, 115)
    arrow(d, 300, 70, 275, 70)
    arrow(d, 132, 70, 160, 70)
    arrow(d, 430, 70, 415, 70)

    # Frontières de confiance
    for x, y, t in [(99, 465, "TB-A"), (275, 300, "TB-B"), (442, 470, "TB-C"), (360, 325, "TB-D"),
                    (357, 155, "TB-E"), (146, 70, "TB-F")]:
        _tb(d, x, y, t)
    # Points de contrôle
    for x, y, t in [(256, 268, "C1"), (186, 437, "C2"), (256, 236, "C3"), (426, 442, "C4"), (426, 392, "C5"),
                    (526, 442, "C6"), (526, 292, "C7"), (526, 255, "C8"), (526, 232, "C9"), (526, 210, "C10"),
                    (411, 112, "C11"), (128, 112, "C12")]:
        _ctrl(d, x, y, t)
    # Mise à l'échelle sur la largeur utile de la page A4 (marges de 1,5 cm)
    k = (A4[0] - 3 * cm) / d.width
    d.scale(k, k)
    d.width, d.height = d.width * k, d.height * k
    return d


# --------------------------------------------------------------------------------------------- contenu
BOUNDARIES = [
    ("TB-A", "Poste <-> fournisseurs LLM", "Prompts et code envoyés au modèle ; code généré et commandes en retour"),
    ("TB-B", "Poste <-> GitHub", "Commits poussés"),
    ("TB-C", "Registres publics <-> poste / CI", "Paquets PyPI, actions GitHub tierces"),
    ("TB-D", "GitHub <-> CI", "Code, workflows, secrets de CI"),
    ("TB-E", "CI <-> production", "Image construite puis déployée"),
    ("TB-F", "Coffre <-> application", "Secrets de production"),
]

THREATS = [
    ("Secret commité par erreur", "TB-B", "C1 gitleaks pre-commit, C10 gitleaks en CI"),
    ("Injection de prompt : l'agent LLM exécute une commande malveillante ou exfiltre un secret", "TB-A",
     "C2 confirmation des commandes, .env inaccessible, C5 revue du diff"),
    ("Code généré vulnérable, dépendance inventée par le LLM", "TB-A", "C5 revue de PR, C8 SAST, C9 SCA"),
    ("Serveur MCP tiers malveillant", "TB-A", "Liste blanche, MCP locaux en priorité"),
    ("Paquet PyPI compromis ou typosquatté", "TB-C", "Versions épinglées, C6 délai Dependabot, C9 SCA"),
    ("Action GitHub détournée", "TB-C", "Actions épinglées par SHA"),
    ("Vol du compte GitHub, faux auteur de commit", "TB-B", "C3 commits signés, C4 branche protégée + MFA"),
    ("Workflow modifié pour voler les secrets de CI", "TB-D", "Permissions minimales, aucun secret en CI, CODEOWNERS"),
    ("Artefact altéré avant le déploiement", "TB-E", "C11 image signée + SBOM"),
    ("Secret de production exposé", "TB-F", "C12 coffre, refus de démarrer sans secret"),
]

OUTDATED = [
    ("P1", "bandit, pip-audit", "non épinglées", "Exécutées en CI : une version piégée s'y lancerait", "Épingler + hash"),
    ("P1", "Dépendances transitives", "non verrouillées", "starlette, cryptography... résolues à chaque installation",
     code("pip-compile --generate-hashes")),
    ("P2", "fastapi", "0.142.2 → 0.165.0", "Exposée à Internet, 23 versions de retard", "Mettre à jour"),
    ("P2", "uvicorn, sqlalchemy, pydantic", "0.54 / 2.1.1 / 2.13.5", "Serveur, base, validation des entrées",
     "Mettre à jour"),
    ("P3", "email-validator, outils de test", "mineures", "Hors production ou faible exposition", "Dependabot"),
]

LICENSES = [
    ("MIT", "fastapi, sqlalchemy, pydantic, argon2-cffi, pyjwt, pytest, locust, schemathesis"),
    ("BSD-3-Clause", "uvicorn, httpx"),
    ("Unlicense", "email-validator"),
    ("ReportLab (type BSD, « non-standard » pour Semgrep)", "reportlab (génération du rapport uniquement)"),
    ("Apache-2.0 (non détectée : version non épinglée)", "bandit, pip-audit"),
]


def bullets(items):
    return [Paragraph(f"- {t}", body) for t in items]


def build(path: Path) -> None:
    sbom = json.loads((ROOT / "reports/sbom/sbom_cyclonedx_1.7.json").read_text())
    s = []
    # 1. Schéma
    s += [Paragraph("1. Schéma de la supply chain", h1), Paragraph(
        "Rouge : zones et frontières de confiance (TB). Vert : points de contrôle sécurité (C1 à C12). "
        "Le maillon nouveau est l'agent LLM : il lit le code, l'envoie à un fournisseur cloud et exécute des "
        "commandes sur le poste.", body), Spacer(1, 6), supply_chain_drawing(), PageBreak()]

    s += [Paragraph("Frontières de confiance", h2)]
    s.append(table(BOUNDARIES, [1.4 * cm, 5.2 * cm, 10.8 * cm], ["ID", "Frontière", "Ce qui la traverse"]))
    s += [Paragraph("Menaces et points de contrôle", h2)]
    s.append(table(THREATS, [7.2 * cm, 1.6 * cm, 8.6 * cm], ["Menace", "Frontière", "Contrôle"], bold_first=False))

    # 2. SBOM
    s += [Paragraph("2. Dépendances et licences", h1), Paragraph(
        "Scan Semgrep Supply Chain du 2026-12-02 (14 dépendances directes) et pip-audit (dépendances transitives "
        "incluses) : " + R2.ok("aucune vulnérabilité connue") + ". Sans CVE, il n'y a pas de score EPSS : la "
        "priorité dépend de l'exposition. Dès qu'un CVE apparaît, on traite d'abord le code atteignable, puis "
        "l'EPSS le plus élevé.", body), Paragraph("Dépendances problématiques", h2)]
    s.append(table(OUTDATED, [1 * cm, 4 * cm, 3.2 * cm, 5.6 * cm, 3.6 * cm],
                   ["Prio.", "Dépendance", "Version", "Risque", "Action"]))
    s += [Paragraph("Licences", h2)]
    s.append(table(LICENSES, [6.4 * cm, 11 * cm], ["Licence", "Dépendances"]))
    s += [Spacer(1, 4), Paragraph(
        "<b>Aucune licence copyleft (GPL, AGPL)</b> : rien n'oblige à publier le code de ToutBet'. SBOM CycloneDX "
        "exporté depuis Semgrep : annexe A.", body), PageBreak()]

    # 3. Pipeline
    s += [Paragraph("3. Pipeline CI", h1), Paragraph(
        "Le job " + code("e2e") + " démarre le vrai serveur (4 workers) et rejoue les 20 abuse stories en HTTP, "
        "à chaque push et pull request, à côté des tests unitaires, de bandit, pip-audit et gitleaks. "
        "Les secrets de test sont générés à chaque exécution et ne sortent jamais de l'étape : la CI n'a besoin "
        "d'aucun vrai secret. Vérifié en local (20/20) et par Semgrep (0 alerte).", body), Spacer(1, 4),
          log((ROOT / ".github/workflows/ci.yml").read_text()), PageBreak()]

    # 4. Secrets
    s += [Paragraph("4. Stratégie des secrets", h1), Paragraph(
        "Secrets : clé JWT, clé HMAC d'audit, secret du webhook PSP (et en production : base de données, clés "
        "PSP/KYC). <b>Règle : le pipeline ne connaît jamais leur valeur, seulement le droit de les lire.</b>", body),
          Paragraph("Définition par le pipeline de déploiement (non réalisé)", h2)]
    s += bullets([
        "Les secrets sont créés dans un coffre (Vault ou Secret Manager du cloud), un espace par environnement.",
        "Le job de déploiement s'authentifie au coffre par OIDC GitHub : jeton de quelques minutes, valable "
        "seulement pour ce dépôt, la branche main et l'environnement production (approbation obligatoire). "
        "Aucune clé permanente dans GitHub Secrets.",
        "Le pipeline donne au service une identité autorisée à lire ses secrets, en lecture seule.",
        "Rotation tous les 90 jours dans le coffre, immédiate en cas de fuite ; chaque lecture est journalisée.",
    ])
    s += [Paragraph("Récupération par l'application", h2)]
    s += bullets([
        "Au démarrage, le service s'authentifie au coffre avec son identité et reçoit les secrets en variables "
        "d'environnement, jamais écrites dans l'image, le dépôt ou les journaux.",
        code("app/config.py") + " les lit et <b>refuse de démarrer</b> si l'un manque ou fait moins de 32 "
        "caractères.",
        "En développement : fichier " + code(".env") + " local, ignoré par git ; gitleaks bloque tout secret commité.",
    ])
    s.append(PageBreak())

    # Annexe SBOM
    comps = sorted(sbom["components"], key=lambda c: c["name"])
    s += [Paragraph("Annexe A - SBOM (CycloneDX 1.7, export Semgrep)", h1), Paragraph(
        f"{len(comps)} composants, exporté le {sbom['metadata']['timestamp'][:10]}. Fichier complet joint : " +
        code("sbom_cyclonedx_1.7.json") + ".", body), Spacer(1, 4)]
    rows = []
    for c in comps:
        lic = ", ".join(l.get("license", {}).get("id") or l.get("license", {}).get("name", "") for l in
                        c.get("licenses", [])) or "non disponible"
        rows.append((c["name"], c.get("version") or "non épinglée", code(c.get("purl", "-")), lic))
    s.append(table(rows, [3.4 * cm, 2.6 * cm, 7.6 * cm, 3.8 * cm], ["Composant", "Version", "purl", "Licence"]))

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(MUTED)
        canvas.drawString(1.5 * cm, 1 * cm, "ToutBet' - Atelier 3 DevSecOps : intégrité des environnements")
        canvas.drawRightString(A4[0] - 1.5 * cm, 1 * cm, f"{doc.page}")
        canvas.restoreState()

    SimpleDocTemplate(str(path), pagesize=A4, leftMargin=1.5 * cm, rightMargin=1.5 * cm, topMargin=1.5 * cm,
                      bottomMargin=1.6 * cm, title="Atelier 3 - ToutBet'", author="Groupe ToutBet'").build(
        s, onFirstPage=footer, onLaterPages=footer)


if __name__ == "__main__":
    build(DOCS / "rapport_atelier3.pdf")
    print("OK")
