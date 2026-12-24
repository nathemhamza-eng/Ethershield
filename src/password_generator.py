"""Générateur de mots de passe robustes basé sur le CSPRNG de ``secrets``."""

from __future__ import annotations

import math
import secrets
from dataclasses import dataclass

MIN_LENGTH = 8
MAX_LENGTH = 128

LOWERCASE = "abcdefghijklmnopqrstuvwxyz"
UPPERCASE = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
DIGITS = "0123456789"
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?/~"
AMBIGUOUS_CHARS = "O0Il1|`'\""


@dataclass(frozen=True)
class PasswordOptions:
    """Options de génération d'un mot de passe aléatoire."""

    length: int = 20
    use_lowercase: bool = True
    use_uppercase: bool = True
    use_digits: bool = True
    use_symbols: bool = True
    avoid_ambiguous: bool = True


def _build_pools(options: PasswordOptions) -> list[str]:
    if not isinstance(options.length, int) or isinstance(options.length, bool):
        raise ValueError("La longueur doit être un nombre entier.")
    if options.length < MIN_LENGTH:
        raise ValueError(
            f"La longueur minimale est de {MIN_LENGTH} caractères."
        )
    if options.length > MAX_LENGTH:
        raise ValueError(
            f"La longueur maximale est de {MAX_LENGTH} caractères."
        )

    pools: list[str] = []
    for enabled, characters in (
        (options.use_lowercase, LOWERCASE),
        (options.use_uppercase, UPPERCASE),
        (options.use_digits, DIGITS),
        (options.use_symbols, SYMBOLS),
    ):
        if not enabled:
            continue
        alphabet = characters
        if options.avoid_ambiguous:
            alphabet = "".join(
                char for char in characters if char not in AMBIGUOUS_CHARS
            )
        if alphabet:
            pools.append(alphabet)

    if not pools:
        raise ValueError("Sélectionnez au moins un type de caractères.")
    if len(pools) > options.length:
        raise ValueError(
            "La longueur est trop courte pour inclure tous les types sélectionnés."
        )
    return pools


def generate_password(options: PasswordOptions | None = None) -> str:
    """Génère un mot de passe aléatoire respectant les options fournies.

    Garantit au moins un caractère de chaque catégorie activée, puis complète
    avec des tirages uniformes dans l'alphabet combiné et mélange le résultat
    avec ``secrets.SystemRandom``.
    """
    options = options or PasswordOptions()
    pools = _build_pools(options)

    characters = [secrets.choice(pool) for pool in pools]
    combined = "".join(pools)
    while len(characters) < options.length:
        characters.append(secrets.choice(combined))

    secrets.SystemRandom().shuffle(characters)
    return "".join(characters)


def password_entropy_bits(options: PasswordOptions | None = None) -> float:
    """Estime l'entropie (en bits) d'un mot de passe produit avec ces options."""
    options = options or PasswordOptions()
    pools = _build_pools(options)
    alphabet_size = sum(len(pool) for pool in pools)
    return options.length * math.log2(alphabet_size)


def estimate_password_entropy(password: str) -> float:
    """Estimation pédagogique de l'entropie d'un mot de passe saisi.

    Suppose que chaque caractère est tiré uniformément dans l'alphabet des
    catégories présentes. Ce n'est pas une mesure de qualité réelle (les
    motifs et mots de dictionnaire ne sont pas détectés).
    """
    if not password:
        return 0.0
    pool_size = 0
    if any(char.islower() for char in password):
        pool_size += 26
    if any(char.isupper() for char in password):
        pool_size += 26
    if any(char.isdigit() for char in password):
        pool_size += 10
    if any(not char.isalnum() for char in password):
        pool_size += 33
    if pool_size == 0:
        pool_size = 26
    return len(password) * math.log2(pool_size)


def strength_label(bits: float) -> str:
    """Retourne un libellé de force en français à partir de l'entropie."""
    if bits < 45:
        return "Très faible"
    if bits < 65:
        return "Faible"
    if bits < 85:
        return "Moyen"
    if bits < 110:
        return "Fort"
    return "Très fort"
