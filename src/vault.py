"""Coffre-fort local chiffré (SQLite + AES-256-GCM + scrypt).

Le mot de passe maître n'est jamais stocké, ni en clair ni haché : il sert
uniquement à dériver les clés en mémoire. La base ne contient que :

- des métadonnées de dérivation (sel, paramètres scrypt) ;
- un vérificateur chiffré authentifié (pour rejeter un mauvais mot de passe) ;
- les entrées chiffrées avec AES-256-GCM (titre, identifiant, mot de passe,
  URL et notes sont chiffrés ensemble dans un blob JSON) ;
- un HMAC-SHA256 sur l'ensemble des lignes du coffre pour détecter toute
  modification, suppression ou insertion dans la base.
"""

from __future__ import annotations

import hmac
import json
import os
import secrets
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterator

from cryptography.exceptions import InvalidTag

from .crypto import (
    FORMAT_VERSION,
    KDF_SALT_BYTES,
    NONCE_BYTES,
    VERIFIER_AAD,
    VERIFIER_PLAINTEXT,
    KdfParams,
    aead_decrypt,
    aead_encrypt,
    compute_index_mac,
    derive_master_key,
    derive_subkeys,
    entry_aad,
    generate_salt,
    verify_index_mac,
    wipe_bytes,
)
from .totp import normalize_totp

MIN_MASTER_PASSWORD_LENGTH = 8
MAX_MASTER_PASSWORD_LENGTH = 4096

MAX_TITLE_LENGTH = 200
MAX_USERNAME_LENGTH = 500
MAX_PASSWORD_LENGTH = 1024
MAX_URL_LENGTH = 2048
MAX_NOTES_LENGTH = 20_000
MAX_FOLDER_LENGTH = 100
MAX_PASSWORD_HISTORY = 10

_CREATE_META_TABLE = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
)
"""

_CREATE_ENTRIES_TABLE = """
CREATE TABLE IF NOT EXISTS entries (
    id TEXT PRIMARY KEY,
    nonce BLOB NOT NULL,
    ciphertext BLOB NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
)
"""

Row = tuple[str, bytes, bytes, str, str]


class VaultError(Exception):
    """Erreur générale du coffre."""


class VaultExistsError(VaultError):
    """Un coffre existe déjà à l'emplacement demandé."""


class VaultNotFoundError(VaultError):
    """Aucun fichier de coffre n'existe à l'emplacement demandé."""


class InvalidMasterPasswordError(VaultError):
    """Mot de passe maître incorrect (ou vérificateur altéré)."""


class TamperedVaultError(VaultError):
    """La base ou ses métadonnées ont été altérées ou corrompues."""


class VaultLockedError(VaultError):
    """L'opération nécessite un coffre déverrouillé."""


class EntryNotFoundError(VaultError):
    """Entrée inexistante."""


class EntryValidationError(VaultError):
    """Les données d'une entrée sont invalides."""


class WeakMasterPasswordError(VaultError):
    """Le mot de passe maître ne respecte pas la politique minimale."""


@dataclass(frozen=True)
class PasswordHistoryItem:
    """Ancien mot de passe d'une entrée, conservé chiffré avec l'entrée."""

    password: str
    changed_at: str

    def __repr__(self) -> str:
        return f"PasswordHistoryItem(password='***', changed_at={self.changed_at!r})"


@dataclass(frozen=True)
class Entry:
    """Entrée en clair, uniquement disponible tant que le coffre est déverrouillé."""

    id: str
    title: str
    username: str
    password: str
    url: str
    notes: str
    created_at: str
    updated_at: str
    folder: str = ""
    favorite: bool = False
    totp: str = ""
    password_history: tuple[PasswordHistoryItem, ...] = ()

    @property
    def has_totp(self) -> bool:
        return bool(self.totp)

    @property
    def password_changed_at(self) -> str:
        """Date du dernier changement de mot de passe connu."""
        if self.password_history:
            return self.password_history[0].changed_at
        return self.created_at

    def to_payload(self) -> dict[str, object]:
        """Contenu chiffré de l'entrée (forme JSON)."""
        return {
            "title": self.title,
            "username": self.username,
            "password": self.password,
            "url": self.url,
            "notes": self.notes,
            "folder": self.folder,
            "favorite": self.favorite,
            "totp": self.totp,
            "password_history": [
                {"password": item.password, "changed_at": item.changed_at}
                for item in self.password_history
            ],
        }

    def __repr__(self) -> str:  # Ne jamais exposer les secrets dans les logs.
        return (
            f"Entry(id={self.id!r}, title={self.title!r}, "
            f"username={self.username!r}, password='***', url={self.url!r}, "
            f"notes='***', folder={self.folder!r}, favorite={self.favorite!r}, "
            f"totp={'***' if self.totp else ''!r}, "
            f"history={len(self.password_history)}, "
            f"created_at={self.created_at!r}, updated_at={self.updated_at!r})"
        )


@dataclass(frozen=True)
class ImportResult:
    """Bilan d'un import d'entrées."""

    imported: int
    duplicates: int
    invalid: int


@dataclass(frozen=True)
class _Header:
    salt: bytes
    params: KdfParams
    verifier_nonce: bytes
    verifier_ciphertext: bytes
    index_mac: str


def default_vault_path() -> Path:
    """Retourne le chemin par défaut du coffre.

    La variable d'environnement ``HIDE_AND_KEEP_VAULT`` permet de le surcharger.
    """
    override = os.environ.get("HIDE_AND_KEEP_VAULT")
    if override:
        return Path(override).expanduser()
    return Path.home() / ".hide_and_keep" / "vault.db"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _validate_text_field(
    data: dict[str, object],
    key: str,
    label: str,
    max_length: int,
    *,
    required: bool = False,
    strip: bool = True,
) -> str:
    value = data.get(key, "")
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise EntryValidationError(f"Le champ « {label} » doit être du texte.")
    if strip:
        value = value.strip()
    if required and not value:
        raise EntryValidationError(f"Le champ « {label} » est obligatoire.")
    if len(value) > max_length:
        raise EntryValidationError(
            f"Le champ « {label} » ne doit pas dépasser {max_length} caractères."
        )
    return value


def _validate_history(value: object) -> list[dict[str, str]]:
    if value is None:
        return []
    if not isinstance(value, (list, tuple)):
        raise EntryValidationError("L'historique des mots de passe est invalide.")
    history: list[dict[str, str]] = []
    for item in value:
        if isinstance(item, PasswordHistoryItem):
            item = {"password": item.password, "changed_at": item.changed_at}
        if (
            not isinstance(item, dict)
            or not isinstance(item.get("password"), str)
            or not isinstance(item.get("changed_at"), str)
            or not item["password"]
            or len(item["password"]) > MAX_PASSWORD_LENGTH
            or len(item["changed_at"]) > 64
        ):
            raise EntryValidationError("L'historique des mots de passe est invalide.")
        history.append({"password": item["password"], "changed_at": item["changed_at"]})
    return history[:MAX_PASSWORD_HISTORY]


def _validate_entry_data(data: dict[str, object]) -> dict[str, object]:
    """Valide et normalise les champs d'une entrée avant chiffrement."""
    if not isinstance(data, dict):
        raise EntryValidationError("Les données de l'entrée sont invalides.")
    favorite = data.get("favorite", False)
    if favorite is None:
        favorite = False
    if not isinstance(favorite, bool):
        raise EntryValidationError("Le champ « Favori » est invalide.")
    raw_totp = data.get("totp", "")
    try:
        totp = normalize_totp(raw_totp if raw_totp is not None else "")
    except ValueError as exc:
        raise EntryValidationError(f"Double authentification (2FA) : {exc}") from exc
    return {
        "folder": _validate_text_field(data, "folder", "Dossier", MAX_FOLDER_LENGTH),
        "favorite": favorite,
        "totp": totp,
        "password_history": _validate_history(data.get("password_history")),
        "title": _validate_text_field(
            data, "title", "Titre", MAX_TITLE_LENGTH, required=True
        ),
        "username": _validate_text_field(
            data, "username", "Identifiant", MAX_USERNAME_LENGTH
        ),
        "password": _validate_text_field(
            data,
            "password",
            "Mot de passe",
            MAX_PASSWORD_LENGTH,
            required=True,
            strip=False,
        ),
        "url": _validate_text_field(data, "url", "Site web", MAX_URL_LENGTH),
        "notes": _validate_text_field(
            data, "notes", "Notes", MAX_NOTES_LENGTH, strip=False
        ),
    }


def _entry_from_clean(
    entry_id: str, clean: dict[str, object], created_at: str, updated_at: str
) -> Entry:
    history = tuple(
        PasswordHistoryItem(password=item["password"], changed_at=item["changed_at"])
        for item in clean["password_history"]  # type: ignore[union-attr]
    )
    return Entry(
        id=entry_id,
        title=clean["title"],  # type: ignore[arg-type]
        username=clean["username"],  # type: ignore[arg-type]
        password=clean["password"],  # type: ignore[arg-type]
        url=clean["url"],  # type: ignore[arg-type]
        notes=clean["notes"],  # type: ignore[arg-type]
        created_at=created_at,
        updated_at=updated_at,
        folder=clean["folder"],  # type: ignore[arg-type]
        favorite=clean["favorite"],  # type: ignore[arg-type]
        totp=clean["totp"],  # type: ignore[arg-type]
        password_history=history,
    )


def _valid_timestamp(value: object) -> str | None:
    if not isinstance(value, str) or not value or len(value) > 64:
        return None
    try:
        datetime.fromisoformat(value)
    except ValueError:
        return None
    return value


def _payload_json(payload: dict[str, object]) -> bytes:
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode(
        "utf-8"
    )


def _parse_header(meta: dict[str, str]) -> _Header:
    """Valide les métadonnées du coffre et retourne un en-tête typé."""
    try:
        if meta.get("format_version") != FORMAT_VERSION:
            raise TamperedVaultError(
                "Version du coffre non prise en charge ou métadonnées altérées."
            )
        if meta.get("kdf") != "scrypt":
            raise TamperedVaultError(
                "Algorithme de dérivation inconnu ou métadonnées altérées."
            )
        salt = bytes.fromhex(meta["kdf_salt"])
        params = KdfParams(
            n=int(meta["kdf_n"]),
            r=int(meta["kdf_r"]),
            p=int(meta["kdf_p"]),
        )
        params.validate()
        verifier_nonce = bytes.fromhex(meta["verifier_nonce"])
        verifier_ciphertext = bytes.fromhex(meta["verifier_ciphertext"])
        index_mac = meta["index_mac"]
    except TamperedVaultError:
        raise
    except (KeyError, ValueError, TypeError) as exc:
        raise TamperedVaultError(
            "Les métadonnées du coffre sont manquantes ou corrompues."
        ) from exc

    if (
        len(salt) != KDF_SALT_BYTES
        or len(verifier_nonce) != NONCE_BYTES
        or not verifier_ciphertext
    ):
        raise TamperedVaultError(
            "Les métadonnées du coffre sont incohérentes ou corrompues."
        )
    if not isinstance(index_mac, str) or len(index_mac) != 64:
        raise TamperedVaultError(
            "L'index d'intégrité du coffre est manquant ou corrompu."
        )
    try:
        bytes.fromhex(index_mac)
    except ValueError as exc:
        raise TamperedVaultError(
            "L'index d'intégrité du coffre est corrompu."
        ) from exc

    return _Header(
        salt=salt,
        params=params,
        verifier_nonce=verifier_nonce,
        verifier_ciphertext=verifier_ciphertext,
        index_mac=index_mac,
    )


class Vault:
    """Gestion d'un coffre SQLite chiffré.

    Utilisation typique ::

        vault = Vault(path)
        vault.initialize("mot de passe maître")  # création
        vault.unlock("mot de passe maître")
        vault.create_entry({"title": ..., "password": ...})
        vault.lock()
    """

    def __init__(
        self,
        path: str | Path | None = None,
        *,
        kdf_params: KdfParams | None = None,
        clock: Callable[[], str] | None = None,
    ) -> None:
        self.path = Path(path).expanduser() if path is not None else default_vault_path()
        self._kdf_params = kdf_params or KdfParams()
        self._kdf_params.validate()
        self._clock = clock or _utc_now_iso
        self._enc_key: bytearray | None = None
        self._mac_key: bytearray | None = None
        self._entries: dict[str, Entry] = {}
        self._unlocked = False

    # ------------------------------------------------------------------ état

    @property
    def is_unlocked(self) -> bool:
        return self._unlocked

    def exists(self) -> bool:
        """Indique si un fichier de coffre non vide existe déjà."""
        try:
            return self.path.is_file() and self.path.stat().st_size > 0
        except OSError:
            return False

    def _require_unlocked(self) -> None:
        if not self._unlocked:
            raise VaultLockedError(
                "Le coffre est verrouillé. Déverrouillez-le avec votre mot de passe maître."
            )

    @staticmethod
    def _check_master_password_policy(password: str) -> None:
        if not isinstance(password, str):
            raise TypeError("Le mot de passe maître doit être une chaîne.")
        if len(password) < MIN_MASTER_PASSWORD_LENGTH:
            raise WeakMasterPasswordError(
                "Le mot de passe maître doit contenir au moins "
                f"{MIN_MASTER_PASSWORD_LENGTH} caractères."
            )
        if len(password) > MAX_MASTER_PASSWORD_LENGTH:
            raise WeakMasterPasswordError(
                "Le mot de passe maître est trop long "
                f"({MAX_MASTER_PASSWORD_LENGTH} caractères maximum)."
            )

    # ------------------------------------------------------------ connexions

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.path), timeout=5.0, isolation_level=None)
        try:
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
                conn.execute("COMMIT")
            except BaseException:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
        finally:
            conn.close()

    @staticmethod
    def _load_meta(conn: sqlite3.Connection) -> dict[str, str]:
        rows = conn.execute("SELECT key, value FROM meta").fetchall()
        return {str(key): str(value) for key, value in rows}

    @staticmethod
    def _read_rows(conn: sqlite3.Connection) -> list[Row]:
        raw_rows = conn.execute(
            "SELECT id, nonce, ciphertext, created_at, updated_at FROM entries"
        ).fetchall()
        rows: list[Row] = []
        for row in raw_rows:
            if (
                len(row) != 5
                or not isinstance(row[0], str)
                or not isinstance(row[1], (bytes, memoryview))
                or not isinstance(row[2], (bytes, memoryview))
                or not isinstance(row[3], str)
                or not isinstance(row[4], str)
            ):
                raise TamperedVaultError(
                    "La base contient des lignes corrompues ou d'un format inattendu."
                )
            rows.append(
                (row[0], bytes(row[1]), bytes(row[2]), row[3], row[4])
            )
        return rows

    # ------------------------------------------------------------- création

    def initialize(self, master_password: str) -> None:
        """Crée un nouveau coffre protégé par ``master_password``.

        Un sel aléatoire est généré, le mot de passe maître est dérivé via
        scrypt puis oublié. Le mot de passe maître n'est jamais écrit sur disque.
        """
        if self.exists():
            raise VaultExistsError(
                f"Un coffre existe déjà à cet emplacement : {self.path}"
            )
        self._check_master_password_policy(master_password)
        self._kdf_params.validate()

        salt = generate_salt()
        master_key = derive_master_key(master_password, salt, self._kdf_params)
        enc_key, mac_key = derive_subkeys(master_key)
        wipe_bytes(master_key)

        preexisting = self.path.exists()
        try:
            verifier_nonce, verifier_ciphertext = aead_encrypt(
                enc_key, VERIFIER_PLAINTEXT, VERIFIER_AAD
            )
            meta = {
                "format_version": FORMAT_VERSION,
                "kdf": "scrypt",
                "kdf_salt": salt.hex(),
                "kdf_n": str(self._kdf_params.n),
                "kdf_r": str(self._kdf_params.r),
                "kdf_p": str(self._kdf_params.p),
                "verifier_nonce": verifier_nonce.hex(),
                "verifier_ciphertext": verifier_ciphertext.hex(),
                "index_mac": compute_index_mac(mac_key, []),
            }

            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                conn = sqlite3.connect(
                    str(self.path), timeout=5.0, isolation_level=None
                )
                try:
                    conn.execute("BEGIN IMMEDIATE")
                    try:
                        conn.execute(_CREATE_META_TABLE)
                        conn.execute(_CREATE_ENTRIES_TABLE)
                        conn.executemany(
                            "INSERT INTO meta (key, value) VALUES (?, ?)",
                            list(meta.items()),
                        )
                        conn.execute("COMMIT")
                    except BaseException:
                        try:
                            conn.execute("ROLLBACK")
                        except sqlite3.Error:
                            pass
                        raise
                finally:
                    conn.close()
            except (sqlite3.Error, OSError) as exc:
                raise VaultError(
                    f"Impossible de créer le coffre : {exc}"
                ) from exc

            if os.name == "posix":
                try:
                    os.chmod(self.path, 0o600)
                except OSError:
                    pass
        except BaseException:
            if not preexisting:
                try:
                    self.path.unlink(missing_ok=True)
                except OSError:
                    pass
            raise
        finally:
            wipe_bytes(enc_key)
            wipe_bytes(mac_key)

    # ---------------------------------------------------------- déverrouillage

    def unlock(self, master_password: str) -> None:
        """Déverrouille le coffre et charge les entrées déchiffrées en mémoire."""
        if not isinstance(master_password, str):
            raise TypeError("Le mot de passe maître doit être une chaîne.")
        if self._unlocked:
            raise VaultError("Le coffre est déjà déverrouillé.")
        if not self.exists():
            raise VaultNotFoundError(
                f"Aucun coffre n'existe à cet emplacement : {self.path}"
            )

        try:
            conn = sqlite3.connect(str(self.path), timeout=5.0)
            try:
                meta = self._load_meta(conn)
                rows = self._read_rows(conn)
            finally:
                conn.close()
        except TamperedVaultError:
            raise
        except sqlite3.Error as exc:
            raise TamperedVaultError(
                "Le fichier du coffre est corrompu ou illisible."
            ) from exc

        header = _parse_header(meta)

        master_key = derive_master_key(master_password, header.salt, header.params)
        enc_key, mac_key = derive_subkeys(master_key)
        wipe_bytes(master_key)

        try:
            try:
                verifier = aead_decrypt(
                    enc_key,
                    header.verifier_nonce,
                    header.verifier_ciphertext,
                    VERIFIER_AAD,
                )
            except (InvalidTag, ValueError):
                raise InvalidMasterPasswordError(
                    "Mot de passe maître incorrect ou coffre altéré."
                ) from None
            if not hmac.compare_digest(verifier, VERIFIER_PLAINTEXT):
                raise InvalidMasterPasswordError(
                    "Mot de passe maître incorrect ou coffre altéré."
                )

            if not verify_index_mac(mac_key, rows, header.index_mac):
                raise TamperedVaultError(
                    "La base de données a été altérée : l'index d'intégrité est invalide."
                )

            entries: dict[str, Entry] = {}
            for row in rows:
                entry = self._decrypt_row(enc_key, row)
                if entry.id in entries:
                    raise TamperedVaultError(
                        "La base contient des identifiants d'entrée en double."
                    )
                entries[entry.id] = entry

            # Tout est valide : on transfère la propriété des clés au coffre.
            self._enc_key = enc_key
            self._mac_key = mac_key
            self._entries = entries
            self._unlocked = True
            enc_key = mac_key = None  # type: ignore[assignment]
        finally:
            if enc_key is not None:
                wipe_bytes(enc_key)
            if mac_key is not None:
                wipe_bytes(mac_key)

    def lock(self) -> None:
        """Verrouille le coffre et efface les clés et entrées en mémoire."""
        if self._enc_key is not None:
            wipe_bytes(self._enc_key)
            self._enc_key = None
        if self._mac_key is not None:
            wipe_bytes(self._mac_key)
            self._mac_key = None
        self._entries.clear()
        self._unlocked = False

    # ----------------------------------------------------------- chiffrement

    @staticmethod
    def _decrypt_row(enc_key: bytes | bytearray, row: Row) -> Entry:
        entry_id, nonce, ciphertext, created_at, updated_at = row
        try:
            plaintext = aead_decrypt(
                enc_key, nonce, ciphertext, entry_aad(entry_id)
            )
        except (InvalidTag, ValueError) as exc:
            raise TamperedVaultError(
                "Une entrée du coffre est corrompue ou a été altérée."
            ) from exc
        try:
            payload = json.loads(plaintext.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise TamperedVaultError(
                "Une entrée du coffre contient des données illisibles."
            ) from exc
        if not isinstance(payload, dict):
            raise TamperedVaultError(
                "Une entrée du coffre contient des données invalides."
            )
        try:
            clean = _validate_entry_data(payload)
        except EntryValidationError as exc:
            raise TamperedVaultError(
                "Une entrée du coffre contient des champs invalides."
            ) from exc
        return _entry_from_clean(entry_id, clean, created_at, updated_at)

    def _encrypt_entry_payload(
        self, entry_id: str, clean: dict[str, object]
    ) -> tuple[bytes, bytes]:
        assert self._enc_key is not None
        return aead_encrypt(
            self._enc_key,
            _payload_json(clean),
            entry_aad(entry_id),
        )

    def _verify_current_index(
        self, conn: sqlite3.Connection, rows: list[Row]
    ) -> None:
        meta = self._load_meta(conn)
        if not verify_index_mac(self._mac_key, rows, meta.get("index_mac")):
            raise TamperedVaultError(
                "La base de données a été modifiée ou altérée. "
                "Verrouillez le coffre et vérifiez son intégrité."
            )

    def _store_index(self, conn: sqlite3.Connection, rows: list[Row]) -> None:
        assert self._mac_key is not None
        new_mac = compute_index_mac(self._mac_key, rows)
        cursor = conn.execute(
            "UPDATE meta SET value = ? WHERE key = 'index_mac'", (new_mac,)
        )
        if cursor.rowcount != 1:
            raise TamperedVaultError(
                "Les métadonnées du coffre sont incomplètes."
            )

    # ----------------------------------------------------------- opérations

    def list_entries(self) -> list[Entry]:
        """Retourne toutes les entrées triées par titre."""
        self._require_unlocked()
        return sorted(
            self._entries.values(), key=lambda entry: (entry.title.casefold(), entry.id)
        )

    def get_entry(self, entry_id: str) -> Entry:
        """Retourne une entrée par son identifiant."""
        self._require_unlocked()
        try:
            return self._entries[entry_id]
        except KeyError:
            raise EntryNotFoundError("Entrée introuvable.") from None

    def search(self, query: str) -> list[Entry]:
        """Recherche dans le titre, l'identifiant, l'URL et le dossier (insensible à la casse)."""
        self._require_unlocked()
        needle = (query or "").strip().casefold()
        entries = self.list_entries()
        if not needle:
            return entries
        return [
            entry
            for entry in entries
            if needle in entry.title.casefold()
            or needle in entry.username.casefold()
            or needle in entry.url.casefold()
            or needle in entry.folder.casefold()
        ]

    def folders(self) -> list[str]:
        """Liste triée des dossiers utilisés par les entrées."""
        self._require_unlocked()
        names = {entry.folder for entry in self._entries.values() if entry.folder}
        return sorted(names, key=str.casefold)

    def set_favorite(self, entry_id: str, favorite: bool) -> Entry:
        """Ajoute ou retire une entrée des favoris."""
        entry = self.get_entry(entry_id)
        payload = entry.to_payload()
        payload["favorite"] = bool(favorite)
        return self.update_entry(entry_id, payload)

    def create_entry(self, data: dict[str, object]) -> Entry:
        """Chiffre et enregistre une nouvelle entrée."""
        self._require_unlocked()
        clean = _validate_entry_data(data)
        entry_id = secrets.token_hex(16)
        now = self._clock()
        nonce, ciphertext = self._encrypt_entry_payload(entry_id, clean)
        entry = _entry_from_clean(entry_id, clean, now, now)

        try:
            with self._transaction() as conn:
                rows = self._read_rows(conn)
                self._verify_current_index(conn, rows)
                conn.execute(
                    "INSERT INTO entries (id, nonce, ciphertext, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (entry_id, nonce, ciphertext, now, now),
                )
                self._store_index(
                    conn, rows + [(entry_id, nonce, ciphertext, now, now)]
                )
        except sqlite3.Error as exc:
            raise VaultError(
                "Impossible d'enregistrer l'entrée (erreur de base de données)."
            ) from exc

        self._entries[entry_id] = entry
        return entry

    def update_entry(self, entry_id: str, data: dict[str, object]) -> Entry:
        """Modifie une entrée existante (nouveau nonce et nouveau chiffré).

        L'historique des mots de passe est géré par le coffre : si le mot de
        passe change, l'ancien est ajouté en tête de l'historique (les
        ``MAX_PASSWORD_HISTORY`` plus récents sont conservés). Un éventuel
        historique fourni dans ``data`` est ignoré.
        """
        self._require_unlocked()
        if entry_id not in self._entries:
            raise EntryNotFoundError("Entrée introuvable.")
        if isinstance(data, dict):
            data = {key: value for key, value in data.items() if key != "password_history"}
        clean = _validate_entry_data(data)
        existing = self._entries[entry_id]
        now = self._clock()
        history = existing.to_payload()["password_history"]
        if clean["password"] != existing.password:
            history = [{"password": existing.password, "changed_at": now}, *history]  # type: ignore[misc]
        clean["password_history"] = history[:MAX_PASSWORD_HISTORY]  # type: ignore[index]
        nonce, ciphertext = self._encrypt_entry_payload(entry_id, clean)
        updated = _entry_from_clean(entry_id, clean, existing.created_at, now)
        new_row: Row = (entry_id, nonce, ciphertext, existing.created_at, now)

        try:
            with self._transaction() as conn:
                rows = self._read_rows(conn)
                self._verify_current_index(conn, rows)
                cursor = conn.execute(
                    "UPDATE entries SET nonce = ?, ciphertext = ?, updated_at = ? "
                    "WHERE id = ?",
                    (nonce, ciphertext, now, entry_id),
                )
                if cursor.rowcount != 1:
                    raise TamperedVaultError(
                        "L'entrée à mettre à jour est absente de la base."
                    )
                self._store_index(
                    conn,
                    [new_row if row[0] == entry_id else row for row in rows],
                )
        except sqlite3.Error as exc:
            raise VaultError(
                "Impossible de modifier l'entrée (erreur de base de données)."
            ) from exc

        self._entries[entry_id] = updated
        return updated

    def delete_entry(self, entry_id: str) -> None:
        """Supprime définitivement une entrée."""
        self._require_unlocked()
        if entry_id not in self._entries:
            raise EntryNotFoundError("Entrée introuvable.")

        try:
            with self._transaction() as conn:
                rows = self._read_rows(conn)
                self._verify_current_index(conn, rows)
                cursor = conn.execute(
                    "DELETE FROM entries WHERE id = ?", (entry_id,)
                )
                if cursor.rowcount != 1:
                    raise TamperedVaultError(
                        "L'entrée à supprimer est absente de la base."
                    )
                self._store_index(
                    conn, [row for row in rows if row[0] != entry_id]
                )
        except sqlite3.Error as exc:
            raise VaultError(
                "Impossible de supprimer l'entrée (erreur de base de données)."
            ) from exc

        del self._entries[entry_id]

    @staticmethod
    def _duplicate_key(entry: Entry | dict[str, object]) -> tuple[str, str, str, str]:
        if isinstance(entry, Entry):
            values = (entry.title, entry.username, entry.password, entry.url)
        else:
            values = tuple(str(entry[key]) for key in ("title", "username", "password", "url"))  # type: ignore[assignment]
        return (values[0].casefold(), values[1], values[2], values[3].casefold())

    def import_entries(self, items: list[dict[str, object]]) -> ImportResult:
        """Importe plusieurs entrées en une seule transaction.

        Les entrées invalides sont ignorées (comptées dans ``invalid``) ainsi
        que celles déjà présentes dans le coffre (même titre, identifiant, mot
        de passe et URL). Les horodatages ``created_at`` / ``updated_at`` fournis
        sont conservés s'ils sont valides.
        """
        self._require_unlocked()
        known = {self._duplicate_key(entry) for entry in self._entries.values()}
        prepared: list[tuple[Entry, Row]] = []
        duplicates = invalid = 0
        for item in items:
            try:
                clean = _validate_entry_data(item)
            except EntryValidationError:
                invalid += 1
                continue
            key = self._duplicate_key(clean)
            if key in known:
                duplicates += 1
                continue
            known.add(key)
            now = self._clock()
            created_at = _valid_timestamp(item.get("created_at")) or now
            updated_at = _valid_timestamp(item.get("updated_at")) or created_at
            entry_id = secrets.token_hex(16)
            nonce, ciphertext = self._encrypt_entry_payload(entry_id, clean)
            prepared.append(
                (
                    _entry_from_clean(entry_id, clean, created_at, updated_at),
                    (entry_id, nonce, ciphertext, created_at, updated_at),
                )
            )

        if prepared:
            try:
                with self._transaction() as conn:
                    rows = self._read_rows(conn)
                    self._verify_current_index(conn, rows)
                    conn.executemany(
                        "INSERT INTO entries (id, nonce, ciphertext, created_at, updated_at) "
                        "VALUES (?, ?, ?, ?, ?)",
                        [row for _entry, row in prepared],
                    )
                    self._store_index(conn, rows + [row for _entry, row in prepared])
            except sqlite3.Error as exc:
                raise VaultError(
                    "Impossible d'importer les entrées (erreur de base de données)."
                ) from exc
            for entry, _row in prepared:
                self._entries[entry.id] = entry

        return ImportResult(imported=len(prepared), duplicates=duplicates, invalid=invalid)

    def change_master_password(
        self, current_password: str, new_password: str
    ) -> None:
        """Change le mot de passe maître : nouveau sel, nouvelles clés, re-chiffrement.

        L'opération est atomique : en cas d'échec, le coffre reste chiffré avec
        l'ancienne clé et le mot de passe maître actuel.
        """
        self._require_unlocked()
        if not isinstance(current_password, str) or not isinstance(new_password, str):
            raise TypeError("Les mots de passe doivent être des chaînes.")
        self._check_master_password_policy(new_password)

        new_enc: bytearray | None = None
        new_mac: bytearray | None = None
        try:
            with self._transaction() as conn:
                meta = self._load_meta(conn)
                header = _parse_header(meta)

                old_master = derive_master_key(
                    current_password, header.salt, header.params
                )
                old_enc, old_mac = derive_subkeys(old_master)
                wipe_bytes(old_master)
                try:
                    try:
                        verifier = aead_decrypt(
                            old_enc,
                            header.verifier_nonce,
                            header.verifier_ciphertext,
                            VERIFIER_AAD,
                        )
                    except (InvalidTag, ValueError):
                        raise InvalidMasterPasswordError(
                            "Mot de passe maître actuel incorrect."
                        ) from None
                    if not hmac.compare_digest(verifier, VERIFIER_PLAINTEXT):
                        raise InvalidMasterPasswordError(
                            "Mot de passe maître actuel incorrect."
                        )

                    rows = self._read_rows(conn)
                    if not verify_index_mac(old_mac, rows, header.index_mac):
                        raise TamperedVaultError(
                            "La base de données a été altérée : "
                            "l'index d'intégrité est invalide."
                        )
                    if {row[0] for row in rows} != set(self._entries):
                        raise TamperedVaultError(
                            "La base de données a été modifiée pendant la session."
                        )

                    new_salt = generate_salt()
                    new_master = derive_master_key(
                        new_password, new_salt, header.params
                    )
                    new_enc, new_mac = derive_subkeys(new_master)
                    wipe_bytes(new_master)

                    verifier_nonce, verifier_ct = aead_encrypt(
                        new_enc, VERIFIER_PLAINTEXT, VERIFIER_AAD
                    )

                    new_rows: list[Row] = []
                    for row in rows:
                        entry_id, _nonce, _ct, created_at, updated_at = row
                        payload = self._entries[entry_id].to_payload()
                        nonce, ct = aead_encrypt(
                            new_enc, _payload_json(payload), entry_aad(entry_id)
                        )
                        conn.execute(
                            "UPDATE entries SET nonce = ?, ciphertext = ? WHERE id = ?",
                            (nonce, ct, entry_id),
                        )
                        new_rows.append(
                            (entry_id, nonce, ct, created_at, updated_at)
                        )

                    updates = {
                        "kdf_salt": new_salt.hex(),
                        "verifier_nonce": verifier_nonce.hex(),
                        "verifier_ciphertext": verifier_ct.hex(),
                        "index_mac": compute_index_mac(new_mac, new_rows),
                    }
                    for key, value in updates.items():
                        cursor = conn.execute(
                            "UPDATE meta SET value = ? WHERE key = ?",
                            (value, key),
                        )
                        if cursor.rowcount != 1:
                            raise TamperedVaultError(
                                "Les métadonnées du coffre sont incomplètes."
                            )
                finally:
                    wipe_bytes(old_enc)
                    wipe_bytes(old_mac)

            # La transaction est validée : on bascule sur les nouvelles clés.
            old_enc_key, old_mac_key = self._enc_key, self._mac_key
            self._enc_key, self._mac_key = new_enc, new_mac
            new_enc = new_mac = None  # type: ignore[assignment]
            wipe_bytes(old_enc_key)
            wipe_bytes(old_mac_key)
        except sqlite3.Error as exc:
            raise VaultError(
                "Impossible de modifier le mot de passe maître "
                "(erreur de base de données)."
            ) from exc
        finally:
            wipe_bytes(new_enc)
            wipe_bytes(new_mac)
