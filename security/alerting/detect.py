"""Moteur d'alerte minimal : applique security/alerting/rules.py aux journaux JSON de l'application.

    python security/alerting/detect.py reports/chaos/server.log            # lecture d'un fichier
    uvicorn app.main:app ... | python security/alerting/detect.py -         # en continu

En production, ces mêmes règles seraient portées dans le SIEM (Loki/Grafana, Elastic, Datadog) ;
ce script sert à les tester sur de vrais journaux et en CI (tests/test_observability.py).
"""
import json
import re
import sys
from collections import defaultdict, deque
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from app.observability import MASK, _luhn  # noqa: E402
from security.alerting.rules import RULES, Rule  # noqa: E402

_PAN_CANDIDATE = re.compile(r"(?<![\d.])(?:\d[ -]?){12,18}\d(?![\d.])")
_CLEAR_PASSWORD = re.compile(r'(?i)\\?"[\w-]*(?:password|mot_de_passe|passwd)[\w-]*\\?"\s*:\s*\\?"([^"\\]*)')


def sensitive_data(line: str) -> str | None:
    """Contrôle indépendant du masquage : la ligne contient-elle encore une carte ou un mot de passe ?"""
    for m in _PAN_CANDIDATE.finditer(line):
        digits = re.sub(r"\D", "", m.group())
        if 13 <= len(digits) <= 19 and _luhn(digits):
            return "numéro de carte"
    for m in _CLEAR_PASSWORD.finditer(line):
        if m.group(1) not in ("", MASK):
            return "mot de passe"
    return None


class Detector:
    def __init__(self, rules: list[Rule] = RULES) -> None:
        self.rules = [r for r in rules if r.event]
        self.windows: dict[tuple, deque] = defaultdict(deque)
        self.last_fired: dict[tuple, float] = {}
        self.alerts: list[dict] = []

    def feed_line(self, line: str) -> list[dict]:
        line = line.strip()
        if not line:
            return []
        try:
            entry = json.loads(line)
        except ValueError:
            return []
        found = []
        leak = sensitive_data(line)
        if leak:
            found += self.feed({"ts": entry.get("ts"), "event": "log.sensitive_data",
                                "fields": {"kind": leak}, "request_id": entry.get("request_id")})
        return found + self.feed(entry)

    def feed(self, entry: dict) -> list[dict]:
        event, fields = entry.get("event"), entry.get("fields") or {}
        try:
            ts = datetime.fromisoformat(entry["ts"]).timestamp()
        except (KeyError, TypeError, ValueError):
            return []
        fired = []
        for rule in self.rules:
            group = fields.get(rule.group_by) if rule.group_by else "*"
            key = (rule.id, str(group))
            if rule.reset_on and event == rule.reset_on:
                self.windows.pop(key, None)
                continue
            if event != rule.event or (rule.where and not rule.where(fields)):
                continue
            win = self.windows[key]
            win.append((ts, fields.get(rule.distinct) if rule.distinct else None))
            while win and ts - win[0][0] > rule.window_s:
                win.popleft()
            count = len({v for _, v in win}) if rule.distinct else len(win)
            # une seule alerte par groupe et par fenêtre (pas de tempête d'alertes)
            if count >= rule.threshold and ts - self.last_fired.get(key, float("-inf")) > rule.window_s:
                self.last_fired[key] = ts
                alert = {"ts": entry["ts"], "rule": rule.id, "name": rule.name, "severity": rule.severity,
                         "group": group, "count": count, "request_id": entry.get("request_id"),
                         "response": rule.response}
                fired.append(alert)
        self.alerts += fired
        return fired


def main(argv: list[str]) -> int:
    src = sys.stdin if not argv or argv[0] == "-" else open(argv[0], encoding="utf-8")
    det = Detector()
    for line in src:
        for alert in det.feed_line(line):
            print(json.dumps(alert, ensure_ascii=False), flush=True)
    return 1 if any(a["severity"] == "Critique" for a in det.alerts) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
