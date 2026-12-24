"""Primitives cryptographiques utilisées par Hide & Keep.

Choix techniques :
- Dérivation de clé : scrypt (memory-hard) avec sel aléatoire de 16 octets.
- Sous-clés : HKDF-SHA256 pour séparer la clé de chiffrement et la clé MAC.
- Chiffrement authentifié : AES-256-GCM avec nonce aléatoire de 96 bits.
- Intégrité globale : HMAC-SHA256 calculé sur l'ensemble des lignes du coffre.
- Aléa : module ``secrets`` (CSPRNG du système d'exploitation).
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

KEY_BYTES = 32
KDF_SALT_BYTES = 16
NONCE_BYTES = 12
FORMAT_VERSION = "1"

# Bornes de sécurité pour les paramètres scrypt relus depuis la base.
# Elles empêchent un fichier falsifié de provoquer une consommation excessive
# de mémoire ou de CPU au déverrouillage.
MIN_SCRYPT_N = 2**14
MAX_SCRYPT_N = 2**17
MIN_SCRYPT_R = 1
MAX_SCRYPT_R = 16
MIN_SCRYPT_P = 1
MAX_SCRYPT_P = 8

VERIFIER_PLAINTEXT = b"hide-and-keep:v1:verifier-ok"
VERIFIER_AAD = b"hide-and-keep:v1:verifier"
ENTRY_AAD_PREFIX = b"hide-and-keep:v1:entry:"
INDEX_MAC_DOMAIN = b"hide-and-keep:v1:index"
HKDF_SALT = b"hide-and-keep:v1:hkdf"
HKDF_INFO_ENCRYPTION = b"hide-and-keep:v1:encryption"
HKDF_INFO_INDEX_MAC = b"hide-and-keep:v1:index-mac"


@dataclass(frozen=True)
class KdfParams:
    """Paramètres scrypt stockés dans les métadonnées du coffre."""

    n: int = 2**15
    r: int = 8
    p: int = 1

    def validate(self) -> None:
        """Vérifie que les paramètres sont sûrs et acceptables."""
        if (
            not isinstance(self.n, int)
            or isinstance(self.n, bool)
            or self.n < MIN_SCRYPT_N
            or self.n > MAX_SCRYPT_N
            or (self.n & (self.n - 1)) != 0
        ):
            raise ValueError(
                "Paramètre scrypt 'n' invalide "
                f"(puissance de 2 attendue entre {MIN_SCRYPT_N} et {MAX_SCRYPT_N})."
            )
        if (
            not isinstance(self.r, int)
            or isinstance(self.r, bool)
            or not (MIN_SCRYPT_R <= self.r <= MAX_SCRYPT_R)
        ):
            raise ValueError("Paramètre scrypt 'r' invalide.")
        if (
            not isinstance(self.p, int)
            or isinstance(self.p, bool)
            or not (MIN_SCRYPT_P <= self.p <= MAX_SCRYPT_P)
        ):
            raise ValueError("Paramètre scrypt 'p' invalide.")


def generate_salt() -> bytes:
    """Retourne un sel aléatoire cryptographiquement sûr."""
    return secrets.token_bytes(KDF_SALT_BYTES)


def generate_nonce() -> bytes:
    """Retourne un nonce aléatoire de 96 bits pour AES-GCM."""
    return secrets.token_bytes(NONCE_BYTES)


def derive_master_key(
    password: str,
    salt: bytes,
    params: KdfParams | None = None,
) -> bytearray:
    """Dérive une clé maître de 32 octets avec scrypt.

    Le résultat est retourné dans un ``bytearray`` afin de pouvoir être effacé
    de la mémoire après dérivation des sous-clés.
    """
    if not isinstance(password, str):
        raise TypeError("Le mot de passe doit être une chaîne de caractères.")
    if not isinstance(salt, (bytes, bytearray, memoryview)):
        raise TypeError("Le sel doit être de type bytes.")
    if len(salt) != KDF_SALT_BYTES:
        raise ValueError(f"Le sel doit contenir exactement {KDF_SALT_BYTES} octets.")

    params = params or KdfParams()
    params.validate()

    password_bytes = password.encode("utf-8")
    # Les versions récentes de cryptography n'acceptent plus ``maxmem`` ;
    # les versions plus anciennes en ont besoin pour n=2**15.
    maxmem = max(64 * 1024 * 1024, 128 * params.n * params.r + 32 * 1024 * 1024)
    try:
        kdf = Scrypt(
            salt=bytes(salt),
            length=KEY_BYTES,
            n=params.n,
            r=params.r,
            p=params.p,
            maxmem=maxmem,
        )
    except TypeError:  # pragma: no cover - dépend de la version de cryptography
        kdf = Scrypt(
            salt=bytes(salt),
            length=KEY_BYTES,
            n=params.n,
            r=params.r,
            p=params.p,
        )
    raw_key = kdf.derive(password_bytes)
    return bytearray(raw_key)


def derive_subkeys(master_key: bytes | bytearray) -> tuple[bytearray, bytearray]:
    """Dérive deux sous-clés indépendantes : chiffrement et MAC d'index."""
    if not isinstance(master_key, (bytes, bytearray, memoryview)):
        raise TypeError("La clé maître doit être de type bytes.")
    material = bytes(master_key)
    encryption_key = HKDF(
        algorithm=hashes.SHA256(),
        length=KEY_BYTES,
        salt=HKDF_SALT,
        info=HKDF_INFO_ENCRYPTION,
    ).derive(material)
    index_mac_key = HKDF(
        algorithm=hashes.SHA256(),
        length=KEY_BYTES,
        salt=HKDF_SALT,
        info=HKDF_INFO_INDEX_MAC,
    ).derive(material)
    return bytearray(encryption_key), bytearray(index_mac_key)


def entry_aad(entry_id: str) -> bytes:
    """Données authentifiées additionnelles liant un chiffré à son identifiant."""
    return ENTRY_AAD_PREFIX + entry_id.encode("utf-8")


def aead_encrypt(
    key: bytes | bytearray,
    plaintext: bytes,
    aad: bytes,
    *,
    nonce: bytes | None = None,
) -> tuple[bytes, bytes]:
    """Chiffre et authentifie ``plaintext`` avec AES-256-GCM.

    Retourne ``(nonce, ciphertext_avec_tag)``. Un nonce aléatoire frais est
    généré si aucun nonce n'est fourni.
    """
    if nonce is None:
        nonce = generate_nonce()
    elif len(nonce) != NONCE_BYTES:
        raise ValueError(f"Le nonce doit contenir exactement {NONCE_BYTES} octets.")
    ciphertext = AESGCM(bytes(key)).encrypt(nonce, plaintext, aad)
    return nonce, ciphertext


def aead_decrypt(
    key: bytes | bytearray,
    nonce: bytes,
    ciphertext: bytes,
    aad: bytes,
) -> bytes:
    """Déchiffre et vérifie le tag GCM. Lève ``InvalidTag`` en cas d'altération."""
    if len(nonce) != NONCE_BYTES:
        raise ValueError(f"Le nonce doit contenir exactement {NONCE_BYTES} octets.")
    return AESGCM(bytes(key)).decrypt(nonce, ciphertext, aad)


def compute_index_mac(
    mac_key: bytes | bytearray,
    rows: list[tuple[str, bytes, bytes, str, str]] | tuple[tuple[str, bytes, bytes, str, str], ...],
) -> str:
    """Calcule l'empreinte HMAC-SHA256 de l'ensemble des lignes du coffre.

    Chaque ligne est un tuple ``(id, nonce, ciphertext, created_at, updated_at)``.
    Les lignes sont triées par identifiant pour être indépendantes de l'ordre
    de stockage. Toute modification, suppression ou ajout de ligne sans la clé
    MAC invalide l'empreinte.
    """
    mac = hmac.new(bytes(mac_key), digestmod=hashlib.sha256)
    mac.update(INDEX_MAC_DOMAIN)
    for entry_id, nonce, ciphertext, created_at, updated_at in sorted(
        rows, key=lambda row: row[0]
    ):
        parts = (
            entry_id.encode("utf-8"),
            bytes(nonce),
            bytes(ciphertext),
            created_at.encode("utf-8"),
            updated_at.encode("utf-8"),
        )
        for part in parts:
            mac.update(hashlib.sha256(part).digest())
    return mac.hexdigest()


def verify_index_mac(
    mac_key: bytes | bytearray,
    rows: list[tuple[str, bytes, bytes, str, str]] | tuple[tuple[str, bytes, bytes, str, str], ...],
    expected_hex: str | None,
) -> bool:
    """Compare l'empreinte attendue et l'empreinte calculée en temps constant."""
    if not isinstance(expected_hex, str):
        return False
    expected_hex = expected_hex.strip().lower()
    if len(expected_hex) != 64:
        return False
    try:
        bytes.fromhex(expected_hex)
    except ValueError:
        return False
    computed = compute_index_mac(mac_key, rows)
    return hmac.compare_digest(computed, expected_hex)


def wipe_bytes(buffer: bytearray | None) -> None:
    """Écrase le contenu d'un buffer de clés en mémoire."""
    if buffer is None:
        return
    for index in range(len(buffer)):
        buffer[index] = 0
