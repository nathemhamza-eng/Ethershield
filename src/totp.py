"""Codes à usage unique basés sur le temps (TOTP, RFC 6238).

Accepte soit une clé secrète en base32 (format affiché par les sites lors de
l'activation de la double authentification), soit une URI ``otpauth://totp/...``
(contenu du QR code).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import struct
import time
from dataclasses import dataclass
from urllib.parse import parse_qs, unquote, urlparse

MAX_TOTP_LENGTH = 1024
_ALGORITHMS = {"SHA1": hashlib.sha1, "SHA256": hashlib.sha256, "SHA512": hashlib.sha512}


@dataclass(frozen=True)
class TotpConfig:
    secret: bytes
    digits: int = 6
    period: int = 30
    algorithm: str = "SHA1"
    issuer: str = ""
    account: str = ""

    def __repr__(self) -> str:  # Ne jamais exposer la clé secrète.
        return (
            f"TotpConfig(secret='***', digits={self.digits}, period={self.period}, "
            f"algorithm={self.algorithm!r}, issuer={self.issuer!r})"
        )


def _decode_base32(value: str) -> bytes:
    cleaned = "".join(value.split()).replace("-", "").upper().rstrip("=")
    if not cleaned:
        raise ValueError("La clé 2FA est vide.")
    padded = cleaned + "=" * (-len(cleaned) % 8)
    try:
        secret = base64.b32decode(padded, casefold=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(
            "Clé 2FA invalide : une clé base32 (lettres A-Z et chiffres 2-7) est attendue."
        ) from exc
    if len(secret) < 10:
        raise ValueError("Clé 2FA trop courte (80 bits minimum).")
    return secret


def parse_totp(value: str) -> TotpConfig:
    """Analyse une clé base32 ou une URI ``otpauth://``. Lève ``ValueError``."""
    if not isinstance(value, str):
        raise ValueError("La clé 2FA doit être du texte.")
    value = value.strip()
    if len(value) > MAX_TOTP_LENGTH:
        raise ValueError("La clé 2FA est trop longue.")
    if not value.lower().startswith("otpauth://"):
        return TotpConfig(secret=_decode_base32(value))

    parsed = urlparse(value)
    if parsed.netloc.lower() != "totp":
        raise ValueError("Seules les URI otpauth://totp/ sont prises en charge.")
    params = {key.lower(): values[-1] for key, values in parse_qs(parsed.query).items()}
    if "secret" not in params:
        raise ValueError("L'URI otpauth ne contient pas de paramètre « secret ».")
    secret = _decode_base32(params["secret"])

    algorithm = params.get("algorithm", "SHA1").upper()
    if algorithm not in _ALGORITHMS:
        raise ValueError(f"Algorithme 2FA non pris en charge : {algorithm}.")
    try:
        digits = int(params.get("digits", "6"))
        period = int(params.get("period", "30"))
    except ValueError as exc:
        raise ValueError("Paramètres « digits » ou « period » invalides.") from exc
    if digits not in (6, 7, 8):
        raise ValueError("Le nombre de chiffres 2FA doit être 6, 7 ou 8.")
    if not 10 <= period <= 300:
        raise ValueError("La période 2FA doit être comprise entre 10 et 300 secondes.")

    label = unquote(parsed.path.lstrip("/"))
    issuer = params.get("issuer", "")
    account = label
    if ":" in label:
        label_issuer, account = label.split(":", 1)
        issuer = issuer or label_issuer
    return TotpConfig(
        secret=secret,
        digits=digits,
        period=period,
        algorithm=algorithm,
        issuer=issuer.strip(),
        account=account.strip(),
    )


def normalize_totp(value: str | None) -> str:
    """Valide une saisie 2FA et retourne sa forme canonique ("" si vide)."""
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValueError("La clé 2FA doit être du texte.")
    value = value.strip()
    if not value:
        return ""
    parse_totp(value)
    if value.lower().startswith("otpauth://"):
        return value
    return "".join(value.split()).replace("-", "").upper().rstrip("=")


def hotp(secret: bytes, counter: int, digits: int = 6, algorithm: str = "SHA1") -> str:
    """Calcule un code HOTP (RFC 4226)."""
    digest = hmac.new(secret, struct.pack(">Q", counter), _ALGORITHMS[algorithm]).digest()
    offset = digest[-1] & 0x0F
    code = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code % (10**digits)).zfill(digits)


def totp_code(config: TotpConfig, at: float | None = None) -> str:
    """Retourne le code TOTP valide à l'instant ``at`` (par défaut : maintenant)."""
    now = time.time() if at is None else at
    return hotp(config.secret, int(now // config.period), config.digits, config.algorithm)


def seconds_remaining(config: TotpConfig, at: float | None = None) -> int:
    """Nombre de secondes avant le renouvellement du code."""
    now = time.time() if at is None else at
    return config.period - int(now) % config.period


def format_code(code: str) -> str:
    """Insère un espace au milieu du code pour la lisibilité (123 456)."""
    middle = len(code) // 2
    return f"{code[:middle]} {code[middle:]}"
