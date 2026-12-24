"""Vérification des mots de passe divulgués (Have I Been Pwned, « Pwned Passwords »).

Principe de k-anonymat : le mot de passe ne quitte jamais l'ordinateur.
On calcule son empreinte SHA-1, on envoie seulement les 5 premiers caractères
hexadécimaux à ``api.pwnedpasswords.com/range/<préfixe>`` ; le service renvoie
toutes les empreintes connues commençant par ce préfixe (plusieurs centaines)
et la comparaison avec le reste de l'empreinte se fait localement.
L'en-tête ``Add-Padding`` demande des réponses complétées de leurres, pour que
la taille de la réponse ne trahisse pas le préfixe.

Documentation : https://haveibeenpwned.com/API/v3#PwnedPasswords
"""

from __future__ import annotations

import hashlib
import urllib.error
import urllib.request
from typing import Callable, Iterable

API_URL = "https://api.pwnedpasswords.com/range/"
USER_AGENT = "Hide-and-Keep-password-manager"
TIMEOUT_SECONDS = 8.0

Fetcher = Callable[[str], str]


class BreachCheckError(Exception):
    """Le service de vérification est injoignable ou a répondu de façon inattendue."""


def sha1_hex(password: str) -> str:
    return hashlib.sha1(password.encode("utf-8")).hexdigest().upper()


def fetch_range(prefix: str, timeout: float = TIMEOUT_SECONDS) -> str:
    """Interroge l'API pour un préfixe de 5 caractères hexadécimaux."""
    if len(prefix) != 5 or any(c not in "0123456789ABCDEF" for c in prefix):
        raise ValueError("Préfixe SHA-1 invalide.")
    request = urllib.request.Request(
        API_URL + prefix,
        headers={"User-Agent": USER_AGENT, "Add-Padding": "true"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310 - URL fixe https
            return response.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        raise BreachCheckError(f"Le service a répondu {exc.code}.") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        raise BreachCheckError(f"Service injoignable ({reason}).") from exc


def count_in_range(body: str, suffix: str) -> int:
    """Nombre d'apparitions de ``suffix`` dans une réponse ``SUFFIXE:COMPTE``."""
    suffix = suffix.upper()
    for line in body.splitlines():
        candidate, _, count = line.strip().partition(":")
        if candidate.upper() == suffix:
            try:
                return int(count)
            except ValueError as exc:
                raise BreachCheckError("Réponse du service illisible.") from exc
    return 0


class BreachChecker:
    """Vérifie des mots de passe en mutualisant les requêtes par préfixe.

    Les réponses (empreintes publiques) sont gardées en mémoire pour la durée
    de vie de l'objet ; aucun mot de passe ni empreinte n'est écrit sur disque.
    """

    def __init__(self, fetch: Fetcher | None = None) -> None:
        self._fetch = fetch or fetch_range
        self._ranges: dict[str, str] = {}

    def count(self, password: str) -> int:
        digest = sha1_hex(password)
        prefix, suffix = digest[:5], digest[5:]
        if prefix not in self._ranges:
            self._ranges[prefix] = self._fetch(prefix)
        return count_in_range(self._ranges[prefix], suffix)

    def count_many(
        self,
        items: Iterable[tuple[str, str]],
        progress: Callable[[int, int], None] | None = None,
    ) -> dict[str, int]:
        """``items`` = ``(clé, mot de passe)`` ; renvoie ``{clé: nombre de fuites}``."""
        items = list(items)
        results: dict[str, int] = {}
        for index, (key, password) in enumerate(items, start=1):
            results[key] = self.count(password)
            if progress is not None:
                progress(index, len(items))
        return results
