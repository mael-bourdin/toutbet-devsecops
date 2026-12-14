"""Règles d'alerte de ToutBet' : source unique du moteur (detect.py) et du tableau du rapport.

Chaque règle porte sur un événement de sécurité émis par l'application (app/observability.py::security_event)
ou sur une source externe (GitHub, PSP, infrastructure) : ces dernières ont event=None et sont configurées
dans l'outil concerné, elles figurent ici pour que la liste soit complète.
"""
from dataclasses import dataclass
from typing import Callable

CRITIQUE, HAUTE, MOYENNE = "Critique", "Haute", "Moyenne"
# Critique : astreinte appelée 24/7 + action automatique ; Haute : astreinte en < 15 min ; Moyenne : ticket du jour


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    condition: str
    severity: str
    response: str
    event: str | None = None  # None : source externe, hors journaux applicatifs
    threshold: int = 1
    window_s: int = 300
    group_by: str | None = None  # champ qui définit « le même compte / la même IP »
    distinct: str | None = None  # compter les valeurs distinctes de ce champ plutôt que les occurrences
    reset_on: str | None = None  # « consécutifs » : compteur remis à zéro par cet événement (même groupe)
    where: Callable[[dict], bool] | None = None
    source: str = "Journal applicatif"


RULES: list[Rule] = [
    # ------------------------------------------------------------------ paiements
    Rule("PAY-01", "Échecs de paiement consécutifs",
         "3 événements payment.failed consécutifs sur le même compte (sans paiement réussi entre deux), en 1 h",
         HAUTE, "Suspendre les dépôts du compte 24 h ; suspicion de test de cartes volées (carding)",
         event="payment.failed", threshold=3, window_s=3600, group_by="user_id", reset_on="payment.succeeded"),
    Rule("PAY-02", "Webhook PSP non authentique",
         "1 webhook à signature absente, invalide ou expirée (le vrai PSP signe toujours)",
         CRITIQUE, "Bloquer l'IP source au WAF ; vérifier la fuite du secret webhook et le faire tourner",
         event="psp.signature_invalid"),
    Rule("PAY-03", "Montant de paiement incohérent",
         "1 webhook signé dont le montant ou le dépôt ne correspond pas à l'intention de paiement",
         CRITIQUE, "Geler le compte concerné ; rapprochement manuel avec le back-office PSP",
         event="psp.amount_mismatch"),
    Rule("PAY-04", "PSP indisponible",
         "5 appels au PSP en échec ou hors délai (3 s) en 1 min, tous comptes confondus",
         HAUTE, "Bandeau « dépôts indisponibles » (disjoncteur) ; ouvrir un incident chez le PSP",
         event="psp.unavailable", threshold=5, window_s=60),
    # ------------------------------------------------------------------ authentification
    Rule("AUTH-01", "Force brute sur un compte",
         "5 échecs de connexion sur le même identifiant en 5 min",
         HAUTE, "Verrouillage progressif du compte, notification à l'utilisateur",
         event="auth.failed", threshold=5, window_s=300, group_by="username"),
    Rule("AUTH-02", "Credential stuffing",
         "Échecs de connexion sur 10 identifiants différents depuis la même IP en 5 min",
         CRITIQUE, "Bloquer l'IP au WAF, CAPTCHA global, vérifier les connexions réussies de cette IP",
         event="auth.failed", threshold=10, window_s=300, group_by="ip", distinct="username"),
    Rule("AUTH-03", "Jetons JWT forgés",
         "5 jetons à signature/format invalide (hors simple expiration) depuis la même IP en 5 min",
         HAUTE, "Bloquer l'IP ; si des jetons forgés sont ACCEPTÉS ailleurs : rotation de la clé JWT",
         event="auth.token_invalid", threshold=5, window_s=300, group_by="ip",
         where=lambda f: f.get("reason") != "ExpiredSignatureError"),
    # ------------------------------------------------------------------ contrôle d'accès
    Rule("AUTHZ-01", "Tentative d'élévation de privilège",
         "3 accès refusés à une route modérateur par le même utilisateur en 10 min",
         HAUTE, "Suspendre la session ; revue du compte",
         event="authz.admin_denied", threshold=3, window_s=600, group_by="user_id"),
    Rule("AUTHZ-02", "Énumération de paris privés (IDOR)",
         "20 accès refusés à des paris par le même utilisateur en 5 min",
         HAUTE, "Bloquer le compte en écriture ; vérifier qu'aucun pari n'a été lu",
         event="bet.access_denied", threshold=20, window_s=300, group_by="user_id"),
    Rule("ADM-01", "Arbitrages en série",
         "10 litiges arbitrés par le même modérateur en 1 h",
         MOYENNE, "Revue à 4 yeux des arbitrages (collusion ou compte modérateur compromis)",
         event="admin.dispute_resolved", threshold=10, window_s=3600, group_by="admin_id"),
    # ------------------------------------------------------------------ argent
    Rule("FIN-01", "Retrait important", "1 demande de retrait >= 1 000 €",
         HAUTE, "Retrait mis en attente de validation manuelle (anti-blanchiment)",
         event="withdrawal.requested", where=lambda f: (f.get("amount_cents") or 0) >= 100_000),
    Rule("FIN-02", "Retraits en rafale", "3 demandes de retrait du même compte en 1 h",
         HAUTE, "Retraits suivants en attente de validation manuelle",
         event="withdrawal.requested", threshold=3, window_s=3600, group_by="user_id"),
    Rule("FIN-03", "Retrait avec mot de passe erroné",
         "3 ré-authentifications de retrait échouées sur le même compte en 15 min",
         CRITIQUE, "Jeton probablement volé : révoquer les sessions du compte, bloquer les retraits",
         event="withdrawal.reauth_failed", threshold=3, window_s=900, group_by="user_id"),
    Rule("FIN-04", "Invariant financier violé",
         "Contrôle périodique (5 min) : grand livre déséquilibré, solde négatif, séquestre faux ou chaîne d'audit "
         "rompue", CRITIQUE, "Geler mises et retraits (interrupteurs) ; enquête sur le grand livre",
         event="invariant.violated"),
    # ------------------------------------------------------------------ application / disponibilité
    Rule("APP-01", "Erreurs serveur en hausse", "10 réponses HTTP 5xx en 1 min",
         HAUTE, "Comparer au dernier déploiement ; retour arrière si corrélé",
         event="http.request", threshold=10, window_s=60, where=lambda f: (f.get("status") or 0) >= 500
         and f.get("status") != 503),
    Rule("APP-04", "Ralentissement de l'API",
         "10 requêtes de plus de 2 s en 1 min (ajoutée après l'expérience de chaos « base lente »)",
         HAUTE, "Vérifier la base (verrous, requêtes lentes) et le PSP ; préparer le mode dégradé",
         event="http.request", threshold=10, window_s=60, where=lambda f: (f.get("ms") or 0) > 2000),
    Rule("APP-02", "Exception non gérée", "1 exception non gérée (trace complète côté serveur uniquement)",
         MOYENNE, "Ticket de correction, avec le request_id", event="http.unhandled_exception"),
    Rule("APP-03", "Limitation de débit saturée", "100 requêtes refusées pour dépassement de débit en 1 min",
         MOYENNE, "Vérifier une attaque par déni de service ou un robot ; règle WAF",
         event="ratelimit.exceeded", threshold=100, window_s=60),
    Rule("OPS-01", "Disjoncteur ouvert", "1 disjoncteur ouvert (création de paris, PSP...)",
         HAUTE, "Mode dégradé actif : diagnostiquer la dépendance en panne", event="resilience.circuit_open"),
    Rule("DATA-01", "Donnée sensible en clair dans les journaux",
         "1 ligne de journal contenant un numéro de carte valide (Luhn) ou un mot de passe non masqué",
         CRITIQUE, "Purger les lignes (et leurs copies SIEM) ; corriger la source ; notification DPO (RGPD)",
         event="log.sensitive_data"),
    # ------------------------------------------------------------------ sources externes
    Rule("SUP-01", "Protection de la branche main contournée",
         "1 push forcé, suppression de la protection de main ou fusion sans revue (journal d'audit GitHub)",
         CRITIQUE, "Geler les déploiements ; revue du commit ; révoquer l'accès en cause",
         source="Journal d'audit GitHub"),
    Rule("SUP-02", "Secret exposé", "1 secret détecté par gitleaks ou par le secret scanning GitHub",
         CRITIQUE, "Rotation immédiate du secret, purge de l'historique", source="CI / GitHub"),
    Rule("SUP-03", "Dépendance vulnérable critique", "1 CVE de score CVSS >= 9 sur une dépendance (pip-audit, Dependabot)",
         HAUTE, "Correctif sous 24 h ou exception signée par le responsable sécurité", source="CI / Dependabot"),
    Rule("INF-01", "Accès d'urgence (bris de glace)",
         "1 utilisation du compte d'urgence ou connexion à la production hors bastion",
         CRITIQUE, "Vérifier le ticket d'incident associé ; sinon révoquer et enquêter", source="Bastion / IAM"),
    Rule("INF-02", "Activité d'un accès révoqué", "1 tentative de connexion avec un compte ou une clé révoqués",
         CRITIQUE, "Vérifier la check-list de révocation ; rechercher une persistance", source="IdP / GitHub / IAM"),
]
