"""Sauvegardes chiffrées et import CSV depuis d'autres gestionnaires.

Format d'une sauvegarde ``.hkbak`` (JSON) ::

    {
      "format": "hide-and-keep-backup", "version": 1,
      "kdf": "scrypt", "salt": "<hex>", "n": 32768, "r": 8, "p": 1,
      "created_at": "<ISO 8601>",
      "nonce": "<hex>", "ciphertext": "<hex>"
    }

Le contenu (liste des entrées) est chiffré avec AES-256-GCM ; la clé est dérivée
du mot de passe de sauvegarde avec scrypt puis HKDF. L'en-tête est authentifié
(AAD) : toute modification de la sauvegarde est détectée à l'import.
"""

from __future__ import annotations

import csv
import io
import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidTag

from .crypto import (
    KDF_SALT_BYTES,
    NONCE_BYTES,
    KdfParams,
    aead_decrypt,
    aead_encrypt,
    derive_master_key,
    derive_subkeys,
    generate_salt,
    wipe_bytes,
)
from .totp import normalize_totp
from .vault import Entry

BACKUP_FORMAT = "hide-and-keep-backup"
BACKUP_VERSION = 1
BACKUP_EXTENSION = ".hkbak"
MIN_BACKUP_PASSWORD_LENGTH = 8
MAX_BACKUP_BYTES = 50 * 1024 * 1024
MAX_CSV_BYTES = 20 * 1024 * 1024
_BACKUP_AAD_PREFIX = b"hide-and-keep:v1:backup|"


class BackupError(Exception):
    """Sauvegarde illisible, altérée ou mot de passe incorrect."""


def _header_aad(header: dict[str, object]) -> bytes:
    canonical = json.dumps(header, sort_keys=True, separators=(",", ":"))
    return _BACKUP_AAD_PREFIX + canonical.encode("utf-8")


def _atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".hkbak-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def export_backup(
    entries: list[Entry],
    path: str | Path,
    password: str,
    *,
    kdf_params: KdfParams | None = None,
) -> int:
    """Écrit une sauvegarde chiffrée des entrées. Retourne le nombre d'entrées."""
    if not isinstance(password, str) or len(password) < MIN_BACKUP_PASSWORD_LENGTH:
        raise BackupError(
            "Le mot de passe de sauvegarde doit contenir au moins "
            f"{MIN_BACKUP_PASSWORD_LENGTH} caractères."
        )
    params = kdf_params or KdfParams()
    salt = generate_salt()
    header: dict[str, object] = {
        "format": BACKUP_FORMAT,
        "version": BACKUP_VERSION,
        "kdf": "scrypt",
        "salt": salt.hex(),
        "n": params.n,
        "r": params.r,
        "p": params.p,
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    items = []
    for entry in entries:
        payload = entry.to_payload()
        payload["created_at"] = entry.created_at
        payload["updated_at"] = entry.updated_at
        items.append(payload)
    plaintext = json.dumps(
        {"entries": items}, ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")

    master = derive_master_key(password, salt, params)
    enc_key, mac_key = derive_subkeys(master)
    wipe_bytes(master)
    try:
        nonce, ciphertext = aead_encrypt(enc_key, plaintext, _header_aad(header))
    finally:
        wipe_bytes(enc_key)
        wipe_bytes(mac_key)

    document = dict(header, nonce=nonce.hex(), ciphertext=ciphertext.hex())
    try:
        _atomic_write(Path(path), json.dumps(document, indent=2).encode("utf-8"))
    except OSError as exc:
        raise BackupError(f"Impossible d'écrire la sauvegarde : {exc}") from exc
    return len(items)


def read_backup(path: str | Path, password: str) -> list[dict[str, object]]:
    """Déchiffre une sauvegarde et retourne la liste des entrées (dictionnaires)."""
    path = Path(path)
    try:
        if path.stat().st_size > MAX_BACKUP_BYTES:
            raise BackupError("Le fichier de sauvegarde est trop volumineux.")
        document = json.loads(path.read_text(encoding="utf-8"))
    except BackupError:
        raise
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BackupError("Fichier de sauvegarde illisible ou corrompu.") from exc
    if not isinstance(document, dict) or document.get("format") != BACKUP_FORMAT:
        raise BackupError("Ce fichier n'est pas une sauvegarde Hide & Keep.")
    if document.get("version") != BACKUP_VERSION or document.get("kdf") != "scrypt":
        raise BackupError("Version de sauvegarde non prise en charge.")

    try:
        header = {
            key: document[key]
            for key in ("format", "version", "kdf", "salt", "n", "r", "p", "created_at")
        }
        salt = bytes.fromhex(document["salt"])
        nonce = bytes.fromhex(document["nonce"])
        ciphertext = bytes.fromhex(document["ciphertext"])
        params = KdfParams(n=int(document["n"]), r=int(document["r"]), p=int(document["p"]))
        params.validate()
    except (KeyError, TypeError, ValueError) as exc:
        raise BackupError("En-tête de sauvegarde invalide ou altéré.") from exc
    if len(salt) != KDF_SALT_BYTES or len(nonce) != NONCE_BYTES:
        raise BackupError("En-tête de sauvegarde invalide ou altéré.")

    master = derive_master_key(password, salt, params)
    enc_key, mac_key = derive_subkeys(master)
    wipe_bytes(master)
    try:
        plaintext = aead_decrypt(enc_key, nonce, ciphertext, _header_aad(header))
    except InvalidTag:
        raise BackupError(
            "Mot de passe de sauvegarde incorrect ou fichier altéré."
        ) from None
    finally:
        wipe_bytes(enc_key)
        wipe_bytes(mac_key)

    try:
        content = json.loads(plaintext.decode("utf-8"))
        items = content["entries"]
        if not isinstance(items, list) or not all(isinstance(i, dict) for i in items):
            raise ValueError
    except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
        raise BackupError("Contenu de sauvegarde invalide.") from exc
    return items


# ------------------------------------------------------------------ CSV

_CSV_ALIASES = {
    "title": ("title", "name", "nom", "titre", "account", "item name"),
    "username": ("username", "login", "login_username", "user", "user name", "email",
                 "identifiant", "utilisateur"),
    "password": ("password", "login_password", "pass", "mot de passe", "motdepasse"),
    "url": ("url", "uri", "login_uri", "website", "website address", "site", "web site",
            "site web", "adresse"),
    "notes": ("notes", "note", "extra", "comments", "comment", "commentaire"),
    "folder": ("folder", "group", "grouping", "folder name", "dossier", "groupe"),
    "totp": ("totp", "login_totp", "otp", "otpauth", "2fa", "one-time password"),
}

# Ordre des colonnes d'un export CSV Keeper (sans ligne d'en-tête).
_KEEPER_ORDER = ("folder", "title", "username", "password", "url", "notes")


def _map_header(row: list[str]) -> dict[str, int] | None:
    mapping: dict[str, int] = {}
    for index, name in enumerate(row):
        normalized = name.strip().casefold()
        for field_name, aliases in _CSV_ALIASES.items():
            if normalized in aliases and field_name not in mapping:
                mapping[field_name] = index
                break
    if "password" in mapping and ("title" in mapping or "url" in mapping):
        return mapping
    return None


def parse_csv(text: str) -> list[dict[str, object]]:
    """Convertit un export CSV (Chrome, Firefox, Bitwarden, Keeper, LastPass…)."""
    if len(text) > MAX_CSV_BYTES:
        raise ValueError("Le fichier CSV est trop volumineux.")
    text = text.lstrip("\ufeff")
    try:
        dialect = csv.Sniffer().sniff(text[:4096], delimiters=",;\t")
    except csv.Error:
        dialect = csv.excel
    rows = [row for row in csv.reader(io.StringIO(text), dialect) if any(c.strip() for c in row)]
    if not rows:
        return []

    mapping = _map_header(rows[0])
    if mapping is not None:
        data_rows = rows[1:]
    else:
        mapping = {name: index for index, name in enumerate(_KEEPER_ORDER)}
        data_rows = rows

    items: list[dict[str, object]] = []
    for row in data_rows:
        item: dict[str, object] = {}
        for field_name, index in mapping.items():
            item[field_name] = row[index] if index < len(row) else ""
        try:
            item["totp"] = normalize_totp(str(item.get("totp", "")))
        except ValueError:
            item["totp"] = ""
        title = str(item.get("title", "")).strip()
        if not title:
            url = str(item.get("url", "")).strip()
            item["title"] = url.split("//")[-1].split("/")[0] if url else "Sans titre"
        items.append(item)
    return items


def read_csv_file(path: str | Path) -> list[dict[str, object]]:
    path = Path(path)
    if path.stat().st_size > MAX_CSV_BYTES:
        raise ValueError("Le fichier CSV est trop volumineux.")
    raw = path.read_bytes()
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = raw.decode("cp1252", errors="replace")
    return parse_csv(text)
