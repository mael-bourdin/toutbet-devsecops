"""Résilience : disjoncteur, interrupteurs de fonctionnalité et injection de pannes (chaos engineering).

L'injection de pannes n'est active que si TOUTBET_CHAOS_ENABLED=1 (jamais en production hors expérience) ;
la panne à injecter est lue dans le fichier JSON TOUTBET_CHAOS_FILE, relu à chaud : supprimer ce fichier
arrête l'expérience immédiatement, sans redémarrer le serveur. Exemple :

    {"bet_creation": {"error_rate": 1.0}, "psp_api": {"latency_ms": 10000}, "db": {"latency_ms": 50}}
"""
import json
import logging
import os
import random
import threading
import time
from dataclasses import dataclass, field

from app.observability import security_event


class ChaosFault(RuntimeError):
    """Panne injectée volontairement."""


class DependencyTimeout(TimeoutError):
    """La dépendance n'a pas répondu dans le délai imparti."""


class Chaos:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._mtime: float | None = None
        self._faults: dict = {}

    @staticmethod
    def enabled() -> bool:
        return os.environ.get("TOUTBET_CHAOS_ENABLED") == "1" and bool(os.environ.get("TOUTBET_CHAOS_FILE"))

    def faults(self) -> dict:
        if not self.enabled():
            return {}
        path = os.environ["TOUTBET_CHAOS_FILE"]
        try:
            mtime = os.stat(path).st_mtime
        except OSError:
            return {}  # fichier absent : aucune panne (arrêt d'urgence = suppression du fichier)
        with self._lock:
            if mtime != self._mtime:
                try:
                    with open(path, encoding="utf-8") as f:
                        self._faults = json.load(f)
                except (OSError, ValueError):
                    self._faults = {}
                self._mtime = mtime
            return self._faults

    def inject(self, point: str, timeout_s: float | None = None) -> None:
        """Point d'injection : latence puis erreur éventuelle. Le délai d'attente du client est respecté."""
        fault = self.faults().get(point)
        if not fault:
            return
        latency = fault.get("latency_ms", 0) / 1000
        if latency:
            if timeout_s is not None and latency > timeout_s:
                time.sleep(timeout_s)
                raise DependencyTimeout(f"{point} : pas de réponse en {timeout_s:g} s")
            time.sleep(latency)
        if random.random() < fault.get("error_rate", 0):
            raise ChaosFault(f"panne injectée sur {point}")


chaos = Chaos()


@dataclass
class CircuitBreaker:
    """Après `threshold` échecs consécutifs, le disjoncteur s'ouvre : les appels échouent immédiatement
    (503) pendant `reset_after_s`, puis UN appel d'essai est autorisé (semi-ouvert)."""
    name: str
    threshold: int = 5
    reset_after_s: float = 30.0
    failures: int = 0
    opened_at: float | None = None
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    @property
    def state(self) -> str:
        if self.opened_at is None:
            return "closed"
        return "half_open" if time.monotonic() - self.opened_at >= self.reset_after_s else "open"

    def allow(self) -> bool:
        with self._lock:
            state = self.state
            if state == "half_open":
                self.opened_at = time.monotonic()  # un seul appel d'essai par période
            return state != "open"

    def retry_after(self) -> int:
        if self.opened_at is None:
            return 0
        return max(1, int(self.reset_after_s - (time.monotonic() - self.opened_at)))

    def success(self) -> None:
        with self._lock:
            if self.opened_at is not None:
                security_event("resilience.circuit_closed", logging.INFO, circuit=self.name)
            self.failures, self.opened_at = 0, None

    def failure(self) -> None:
        with self._lock:
            self.failures += 1
            if self.failures >= self.threshold and (self.opened_at is None or self.state != "open"):
                self.opened_at = time.monotonic()
                security_event("resilience.circuit_open", circuit=self.name, failures=self.failures)

    def reset(self) -> None:
        with self._lock:
            self.failures, self.opened_at = 0, None


bet_creation_breaker = CircuitBreaker("bet_creation")
# PSP : réessai après 10 s (l'expérience de chaos a montré qu'avec 30 s les dépôts restaient refusés
# jusqu'à 30 s après le retour du PSP)
psp_breaker = CircuitBreaker("psp_api", threshold=3, reset_after_s=10.0)


def feature_enabled(name: str) -> bool:
    """Interrupteur (kill switch) : TOUTBET_FEATURE_<NOM>=0 désactive une fonctionnalité sans déploiement."""
    return os.environ.get(f"TOUTBET_FEATURE_{name.upper()}", "1") != "0"
