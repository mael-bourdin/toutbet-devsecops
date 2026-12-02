"""Journalisation structurée (JSON Lines), corrélation par request_id et masquage des données sensibles.

Principe (RGPD / PCI-DSS) : les journaux ne contiennent que des événements à champs explicites (liste blanche),
jamais un corps de requête brut. Le masquage ci-dessous est une seconde barrière : il s'applique à TOUT ce qui
sort par le module logging (message, champs, pile d'appels), y compris les journaux d'uvicorn et des bibliothèques.
"""
import contextvars
import json
import logging
import re
import sys
from datetime import datetime, timezone

request_id_var: contextvars.ContextVar[str | None] = contextvars.ContextVar("request_id", default=None)

SECURITY = logging.getLogger("toutbet.security")
MASK = "***"
PAN_MASK = "[CARTE MASQUÉE]"
JWT_MASK = "[JWT MASQUÉ]"

# clés dont la valeur ne doit jamais être journalisée, quel que soit le format (JSON, k=v, en-tête)
# - fragments : sensibles où qu'ils apparaissent dans le nom (new_password, X-Api-Key, psp_signature...) ;
# - mots courts : sensibles seulement en tant que nom complet (« pan » mais pas « company »).
SENSITIVE_FRAGMENTS = ("password", "passwd", "mot_de_passe", "secret", "token", "authorization", "api_key",
                       "apikey", "api-key", "card_number", "cardnumber", "iban", "cookie", "signature",
                       "private_key")
SENSITIVE_WORDS = ("pwd", "pan", "cvv", "cvc", "cvx", "cvv2", "card")


def is_sensitive_key(key: str) -> bool:
    k = key.lower().strip("\"' ")
    return k in SENSITIVE_WORDS or any(f in k for f in SENSITIVE_FRAGMENTS)


_FRAG = "|".join(re.escape(k) for k in SENSITIVE_FRAGMENTS)
_WORDS = "|".join(re.escape(k) for k in SENSITIVE_WORDS)
# "password": "x"  |  password=x  |  Authorization: Bearer x
_KV = re.compile(rf"""(?ix)
    (["']?(?:[\w-]*(?:{_FRAG})[\w-]*|(?<![\w-])(?:{_WORDS})(?![\w-]))["']?)   # clé
    (\s*[:=]\s*)                                  # séparateur
    (?:bearer\s+|basic\s+)?                       # schéma d'authentification
    ("[^"]*"|'[^']*'|[^\s,;&}}\]]+)               # valeur
""")
_JWT = re.compile(r"eyJ[\w-]{5,}\.eyJ[\w-]{5,}\.[\w-]{10,}")
_PAN = re.compile(r"(?<![\d.])(?:\d[ -]?){12,18}\d(?![\d.])")  # 13 à 19 chiffres, espaces/tirets tolérés


def _luhn(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return total % 10 == 0


def _mask_pan(match: re.Match) -> str:
    digits = re.sub(r"\D", "", match.group())
    return PAN_MASK if 13 <= len(digits) <= 19 and _luhn(digits) else match.group()


def _mask_kv(match: re.Match) -> str:
    value = match.group(3)
    quote = value[0] if value[:1] in "\"'" else ""
    return f"{match.group(1)}{match.group(2)}{quote}{MASK}{quote}"


def redact(text: str) -> str:
    """Masque numéros de carte (Luhn), JWT et valeurs associées à une clé sensible."""
    if not text:
        return text
    text = _KV.sub(_mask_kv, text)  # d'abord les paires clé/valeur (la valeur est masquée en entier)
    text = _JWT.sub(JWT_MASK, text)
    return _PAN.sub(_mask_pan, text)


def redact_obj(obj, key: str = ""):
    """Masquage récursif des champs structurés : clé sensible -> valeur remplacée, chaîne -> redact()."""
    if key and is_sensitive_key(key):
        return MASK
    if isinstance(obj, dict):
        return {k: redact_obj(v, str(k)) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [redact_obj(v) for v in obj]
    if isinstance(obj, str):
        return redact(obj)
    if isinstance(obj, (int, float, bool)) or obj is None:
        if isinstance(obj, int) and not isinstance(obj, bool) and len(str(abs(obj))) >= 13:
            return redact(str(obj))  # un PAN passé comme entier
        return obj
    return redact(str(obj))


class JsonFormatter(logging.Formatter):
    """Une ligne JSON par événement : exploitable par un SIEM et par security/alerting/detect.py."""

    def format(self, record: logging.LogRecord) -> str:
        entry = {
            "ts": datetime.fromtimestamp(record.created, timezone.utc).isoformat(timespec="milliseconds"),
            "level": record.levelname,
            "logger": record.name,
            "event": getattr(record, "event", None) or "log",
            "msg": redact(record.getMessage()),
            "request_id": request_id_var.get(),
        }
        fields = getattr(record, "fields", None)
        if fields:
            entry["fields"] = redact_obj(fields)
        if record.exc_info:
            entry["exc"] = redact(self.formatException(record.exc_info))
        # dernière passe sur la ligne complète (motifs sans ambiguïté uniquement : carte et JWT)
        line = json.dumps(entry, ensure_ascii=False, default=str)
        return _PAN.sub(_mask_pan, _JWT.sub(JWT_MASK, line))


_configured = False


def configure_logging(stream=None, level: int = logging.INFO) -> logging.Handler:
    """Installe le format JSON masqué sur la racine et y raccorde uvicorn (journaux d'accès compris)."""
    global _configured
    root = logging.getLogger()
    handler = logging.StreamHandler(stream or sys.stdout)
    handler.setFormatter(JsonFormatter())
    handler.set_name("toutbet-json")
    for h in [h for h in root.handlers if h.get_name() == "toutbet-json"]:
        root.removeHandler(h)
    root.addHandler(handler)
    root.setLevel(level)
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        lg = logging.getLogger(name)
        lg.handlers.clear()
        lg.propagate = True
    _configured = True
    return handler


def security_event(event: str, level: int = logging.WARNING, **fields) -> None:
    """Événement de sécurité à champs explicites : source des règles d'alerte (security/alerting/rules.py)."""
    SECURITY.log(level, event, extra={"event": event, "fields": fields})
