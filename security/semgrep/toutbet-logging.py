# Cas de test de la règle (semgrep --test security/semgrep) : jamais exécuté.
import logging

log = logging.getLogger("x")


def f(body, request, user, security_event):
    # ruleid: toutbet-log-donnee-sensible
    log.info("connexion %s %s", body.username, body.password)
    # ruleid: toutbet-log-donnee-sensible
    log.error("webhook reçu", extra={"raw": request.body})
    # ruleid: toutbet-log-donnee-sensible
    security_event("auth.failed", password=body.password)
    # ruleid: toutbet-log-donnee-sensible
    log.warning("carte refusée %s", body.card_number)
    # ruleid: toutbet-log-donnee-sensible
    log.debug("en-têtes %s", request.headers)
    # ruleid: toutbet-log-donnee-sensible
    print("jeton", user.access_token)
    # ok: toutbet-log-donnee-sensible
    log.info("connexion %s", body.username)
    # ok: toutbet-log-donnee-sensible
    security_event("auth.failed", username=body.username, ip=request.client.host)
    # ok: toutbet-log-donnee-sensible
    log.info("%s %s", request.method, request.url.path)
