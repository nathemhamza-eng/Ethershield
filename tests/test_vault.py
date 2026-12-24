from __future__ import annotations

import sqlite3

import pytest

from src.crypto import KdfParams
from src.vault import (
    MIN_MASTER_PASSWORD_LENGTH,
    Entry,
    EntryNotFoundError,
    EntryValidationError,
    InvalidMasterPasswordError,
    TamperedVaultError,
    Vault,
    VaultError,
    VaultExistsError,
    VaultLockedError,
    VaultNotFoundError,
    WeakMasterPasswordError,
    default_vault_path,
)
from tests.conftest import MASTER_PASSWORD


def _entry_data(**overrides):
    data = {
        "title": "GitHub",
        "username": "alice@example.com",
        "password": "S3cur3-P@ssword!",
        "url": "https://github.com",
        "notes": "Compte professionnel",
    }
    data.update(overrides)
    return data


def _raw_meta(vault_path) -> dict[str, str]:
    conn = sqlite3.connect(str(vault_path))
    try:
        return dict(conn.execute("SELECT key, value FROM meta").fetchall())
    finally:
        conn.close()


def _raw_rows(vault_path):
    conn = sqlite3.connect(str(vault_path))
    try:
        return conn.execute(
            "SELECT id, nonce, ciphertext, created_at, updated_at FROM entries ORDER BY id"
        ).fetchall()
    finally:
        conn.close()


def test_initialize_creates_vault_without_storing_master_password(vault, vault_path):
    vault.initialize(MASTER_PASSWORD)
    assert vault.exists()
    assert vault_path.exists()

    raw = vault_path.read_bytes()
    assert MASTER_PASSWORD.encode("utf-8") not in raw

    meta = _raw_meta(vault_path)
    assert meta["format_version"] == "1"
    assert meta["kdf"] == "scrypt"
    assert len(bytes.fromhex(meta["kdf_salt"])) == 16
    assert meta["kdf_n"] == str(2**14)
    assert meta["kdf_r"] == "8"
    assert meta["kdf_p"] == "1"
    assert len(meta["index_mac"]) == 64
    assert len(bytes.fromhex(meta["verifier_nonce"])) == 12
    assert len(bytes.fromhex(meta["verifier_ciphertext"])) > 16

    rows = _raw_rows(vault_path)
    assert rows == []
    assert not vault.is_unlocked


def test_initialize_refuses_existing_vault_and_weak_passwords(vault):
    with pytest.raises(WeakMasterPasswordError):
        vault.initialize("short")
    with pytest.raises(WeakMasterPasswordError):
        vault.initialize("x" * (MIN_MASTER_PASSWORD_LENGTH - 1))
    assert not vault.exists()

    vault.initialize(MASTER_PASSWORD)
    with pytest.raises(VaultExistsError):
        vault.initialize(MASTER_PASSWORD)
    fresh = Vault(vault.path.parent / "fresh.db", kdf_params=KdfParams(n=2**14))
    with pytest.raises(WeakMasterPasswordError):
        fresh.initialize("short")
    assert not fresh.exists()


def test_unlock_with_correct_and_wrong_password(vault, vault_path):
    with pytest.raises(VaultNotFoundError):
        vault.unlock(MASTER_PASSWORD)

    vault.initialize(MASTER_PASSWORD)
    with pytest.raises(InvalidMasterPasswordError):
        vault.unlock("mauvais mot de passe")
    assert not vault.is_unlocked
    with pytest.raises(VaultLockedError):
        vault.list_entries()

    vault.unlock(MASTER_PASSWORD)
    assert vault.is_unlocked
    assert vault.list_entries() == []
    with pytest.raises(VaultError):
        vault.unlock(MASTER_PASSWORD)  # déjà déverrouillé

    vault.lock()
    assert not vault.is_unlocked
    assert vault.exists()  # le fichier reste présent après verrouillage


def test_full_crud_and_persistence(vault, vault_path, fast_kdf):
    vault.initialize(MASTER_PASSWORD)
    vault.unlock(MASTER_PASSWORD)

    first = vault.create_entry(_entry_data())
    second = vault.create_entry(
        _entry_data(
            title="Banque — accès client",
            username="client-123",
            password="Pässwörd-avec-accents-éàü",
            url="https://banque.example",
            notes="",
        )
    )
    assert isinstance(first, Entry)
    assert len(first.id) == 32
    assert first.title == "GitHub"
    assert first.created_at == first.updated_at
    assert "password='***'" in repr(first)
    assert first.password not in repr(first)
    assert first.notes not in repr(first)

    entries = vault.list_entries()
    assert [entry.title for entry in entries] == ["Banque — accès client", "GitHub"]
    assert vault.get_entry(first.id) == first
    with pytest.raises(EntryNotFoundError):
        vault.get_entry("inconnu")

    # Recherche insensible à la casse dans titre / identifiant / URL.
    assert [e.id for e in vault.search("github")] == [first.id]
    assert [e.id for e in vault.search("GITHUB")] == [first.id]
    assert [e.id for e in vault.search("alice@")] == [first.id]
    assert [e.id for e in vault.search("banque.example")] == [second.id]
    assert vault.search("") == entries
    assert vault.search("aucun résultat") == []

    # Mise à jour : nouveau chiffré, created_at conservé, updated_at mis à jour.
    before_rows = {row[0]: row for row in _raw_rows(vault_path)}
    updated = vault.update_entry(
        first.id,
        _entry_data(title="GitHub Pro", password="Nouveau-Mot-De-Passe-2026!"),
    )
    after_rows = {row[0]: row for row in _raw_rows(vault_path)}
    assert updated.id == first.id
    assert updated.title == "GitHub Pro"
    assert updated.created_at == first.created_at
    assert updated.updated_at >= first.updated_at
    assert after_rows[first.id][1] != before_rows[first.id][1]
    assert after_rows[first.id][2] != before_rows[first.id][2]
    assert updated in vault.list_entries()

    with pytest.raises(EntryNotFoundError):
        vault.update_entry("inconnu", _entry_data())

    # Rien en clair dans le fichier SQLite ni dans les données brutes.
    raw = vault_path.read_bytes()
    for secret in (
        MASTER_PASSWORD,
        "GitHub",
        "GitHub Pro",
        "alice@example.com",
        "S3cur3-P@ssword!",
        "Nouveau-Mot-De-Passe-2026!",
        "Pässwörd-avec-accents-éàü",
        "banque.example",
        "Compte professionnel",
    ):
        assert secret.encode("utf-8") not in raw

    # Verrouillage puis nouvelle instance : les entrées sont retrouvées.
    vault.lock()
    with pytest.raises(VaultLockedError):
        vault.create_entry(_entry_data())
    with pytest.raises(VaultLockedError):
        vault.update_entry(first.id, _entry_data())
    with pytest.raises(VaultLockedError):
        vault.delete_entry(first.id)
    with pytest.raises(VaultLockedError):
        vault.search("GitHub")

    reopened = Vault(vault_path, kdf_params=fast_kdf)
    reopened.unlock(MASTER_PASSWORD)
    assert {e.id for e in reopened.list_entries()} == {first.id, second.id}
    assert reopened.get_entry(first.id).title == "GitHub Pro"
    assert reopened.get_entry(second.id).password == "Pässwörd-avec-accents-éàü"

    # Suppression.
    reopened.delete_entry(first.id)
    assert [e.id for e in reopened.list_entries()] == [second.id]
    assert len(_raw_rows(vault_path)) == 1
    with pytest.raises(EntryNotFoundError):
        reopened.delete_entry(first.id)
    reopened.lock()

    third = Vault(vault_path, kdf_params=fast_kdf)
    third.unlock(MASTER_PASSWORD)
    assert [e.id for e in third.list_entries()] == [second.id]
    third.lock()


def test_identical_entries_have_different_nonces_and_ciphertexts(vault, vault_path):
    vault.initialize(MASTER_PASSWORD)
    vault.unlock(MASTER_PASSWORD)
    first = vault.create_entry(_entry_data())
    second = vault.create_entry(_entry_data())
    rows = {row[0]: row for row in _raw_rows(vault_path)}
    assert rows[first.id][1] != rows[second.id][1]
    assert rows[first.id][2] != rows[second.id][2]
    assert first.id != second.id


def test_entry_validation(vault):
    vault.initialize(MASTER_PASSWORD)
    vault.unlock(MASTER_PASSWORD)

    with pytest.raises(EntryValidationError):
        vault.create_entry(_entry_data(title="   "))
    with pytest.raises(EntryValidationError):
        vault.create_entry(_entry_data(password=""))
    with pytest.raises(EntryValidationError):
        vault.create_entry(_entry_data(title="x" * 201))
    with pytest.raises(EntryValidationError):
        vault.create_entry(_entry_data(title=123))
    with pytest.raises(EntryValidationError):
        vault.create_entry("pas un dict")  # type: ignore[arg-type]

    entry = vault.create_entry(_entry_data(username=None, url=None, notes=None))
    assert entry.username == ""
    assert entry.url == ""
    assert entry.notes == ""
    assert vault.get_entry(entry.id).title == "GitHub"


def test_tampered_ciphertext_is_detected(vault, vault_path):
    vault.initialize(MASTER_PASSWORD)
    vault.unlock(MASTER_PASSWORD)
    entry = vault.create_entry(_entry_data())
    vault.lock()

    conn = sqlite3.connect(str(vault_path))
    try:
        ciphertext = bytearray(
            conn.execute(
                "SELECT ciphertext FROM entries WHERE id = ?", (entry.id,)
            ).fetchone()[0]
        )
        ciphertext[-1] ^= 0x01
        conn.execute(
            "UPDATE entries SET ciphertext = ? WHERE id = ?",
            (bytes(ciphertext), entry.id),
        )
        conn.commit()
    finally:
        conn.close()

    with pytest.raises(TamperedVaultError):
        vault.unlock(MASTER_PASSWORD)
    assert not vault.is_unlocked


def test_deleted_row_is_detected_by_index_mac(vault, vault_path):
    vault.initialize(MASTER_PASSWORD)
    vault.unlock(MASTER_PASSWORD)
    first = vault.create_entry(_entry_data(title="Premier"))
    vault.create_entry(_entry_data(title="Deuxième"))
    vault.lock()

    conn = sqlite3.connect(str(vault_path))
    try:
        conn.execute("DELETE FROM entries WHERE id = ?", (first.id,))
        conn.commit()
    finally:
        conn.close()

    with pytest.raises(TamperedVaultError):
        vault.unlock(MASTER_PASSWORD)


def test_inserted_row_and_modified_timestamp_are_detected(vault, vault_path):
    vault.initialize(MASTER_PASSWORD)
    vault.unlock(MASTER_PASSWORD)
    entry = vault.create_entry(_entry_data())
    vault.lock()

    conn = sqlite3.connect(str(vault_path))
    try:
        conn.execute(
            "UPDATE entries SET updated_at = ? WHERE id = ?",
            ("2099-01-01T00:00:00+00:00", entry.id),
        )
        conn.commit()
    finally:
        conn.close()
    with pytest.raises(TamperedVaultError):
        vault.unlock(MASTER_PASSWORD)

    # Remise en état de l'horodatage puis insertion d'une ligne factice.
    conn = sqlite3.connect(str(vault_path))
    try:
        conn.execute(
            "UPDATE entries SET updated_at = ? WHERE id = ?",
            (entry.updated_at, entry.id),
        )
        conn.execute(
            "INSERT INTO entries (id, nonce, ciphertext, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?)",
            ("fake", b"\x00" * 12, b"fake-ciphertext", "2026-01-01", "2026-01-01"),
        )
        conn.commit()
    finally:
        conn.close()
    with pytest.raises(TamperedVaultError):
        vault.unlock(MASTER_PASSWORD)


def test_swapping_ciphertext_between_entries_is_detected(vault, vault_path):
    vault.initialize(MASTER_PASSWORD)
    vault.unlock(MASTER_PASSWORD)
    first = vault.create_entry(_entry_data(title="Premier"))
    second = vault.create_entry(_entry_data(title="Deuxième"))
    vault.lock()

    # Échange des couples (nonce, ciphertext) : l'index MAC et l'AAD doivent refuser.
    rows = {row[0]: row for row in _raw_rows(vault_path)}
    conn = sqlite3.connect(str(vault_path))
    try:
        conn.execute(
            "UPDATE entries SET nonce = ?, ciphertext = ? WHERE id = ?",
            (rows[second.id][1], rows[second.id][2], first.id),
        )
        conn.commit()
    finally:
        conn.close()
    with pytest.raises(TamperedVaultError):
        vault.unlock(MASTER_PASSWORD)


def test_tampered_metadata_is_detected(vault, vault_path):
    vault.initialize(MASTER_PASSWORD)
    vault.unlock(MASTER_PASSWORD)
    vault.create_entry(_entry_data())
    vault.lock()

    conn = sqlite3.connect(str(vault_path))
    try:
        conn.execute("UPDATE meta SET value = '1' WHERE key = 'index_mac'")
        conn.commit()
    finally:
        conn.close()
    with pytest.raises(TamperedVaultError):
        vault.unlock(MASTER_PASSWORD)

    # Les paramètres KDF hors bornes sont rejetés sans consommer trop de ressources.
    conn = sqlite3.connect(str(vault_path))
    try:
        conn.execute("UPDATE meta SET value = ? WHERE key = 'index_mac'", ("0" * 64,))
        conn.execute("UPDATE meta SET value = '1073741824' WHERE key = 'kdf_n'")
        conn.commit()
    finally:
        conn.close()
    with pytest.raises(TamperedVaultError):
        vault.unlock(MASTER_PASSWORD)


def test_tampered_verifier_is_rejected(vault, vault_path):
    vault.initialize(MASTER_PASSWORD)
    vault.unlock(MASTER_PASSWORD)
    vault.lock()

    conn = sqlite3.connect(str(vault_path))
    try:
        raw = bytes.fromhex(
            conn.execute(
                "SELECT value FROM meta WHERE key = 'verifier_ciphertext'"
            ).fetchone()[0]
        )
        tampered = bytes([raw[0] ^ 0x01]) + raw[1:]
        conn.execute(
            "UPDATE meta SET value = ? WHERE key = 'verifier_ciphertext'",
            (tampered.hex(),),
        )
        conn.commit()
    finally:
        conn.close()

    with pytest.raises(InvalidMasterPasswordError) as excinfo:
        vault.unlock(MASTER_PASSWORD)
    assert "altéré" in str(excinfo.value)


def test_corrupt_or_non_sqlite_file_is_detected(vault_path):
    vault_path.write_bytes(b"ceci n'est pas une base SQLite" * 10)
    vault = Vault(vault_path, kdf_params=KdfParams(n=2**14))
    assert vault.exists()
    with pytest.raises(TamperedVaultError):
        vault.unlock(MASTER_PASSWORD)


def test_write_detects_external_modification_during_session(unlocked_vault, vault_path):
    entry = unlocked_vault.create_entry(_entry_data())
    # Modification externe pendant que le coffre est déverrouillé.
    conn = sqlite3.connect(str(vault_path))
    try:
        conn.execute("DELETE FROM entries WHERE id = ?", (entry.id,))
        conn.commit()
    finally:
        conn.close()

    with pytest.raises(TamperedVaultError):
        unlocked_vault.create_entry(_entry_data(title="Autre"))
    assert len(_raw_rows(vault_path)) == 0
    assert len(unlocked_vault.list_entries()) == 1


def test_change_master_password_rekeys_all_entries(vault, vault_path):
    vault.initialize(MASTER_PASSWORD)
    vault.unlock(MASTER_PASSWORD)
    first = vault.create_entry(_entry_data(title="Premier"))
    second = vault.create_entry(_entry_data(title="Deuxième", password="Autre-Mdp-!")
    )
    before_meta = _raw_meta(vault_path)
    before_rows = {row[0]: row for row in _raw_rows(vault_path)}

    with pytest.raises(InvalidMasterPasswordError):
        vault.change_master_password("mauvais", "Nouveau-Mot-De-Passe-2026!")
    with pytest.raises(WeakMasterPasswordError):
        vault.change_master_password(MASTER_PASSWORD, "court")
    assert _raw_meta(vault_path) == before_meta

    new_password = "Nouveau-Mot-De-Passe-Maître-2026!"
    vault.change_master_password(MASTER_PASSWORD, new_password)
    after_meta = _raw_meta(vault_path)
    after_rows = {row[0]: row for row in _raw_rows(vault_path)}

    assert after_meta["kdf_salt"] != before_meta["kdf_salt"]
    assert after_meta["verifier_nonce"] != before_meta["verifier_nonce"]
    assert after_meta["verifier_ciphertext"] != before_meta["verifier_ciphertext"]
    assert after_meta["index_mac"] != before_meta["index_mac"]
    for entry_id in after_rows:
        assert after_rows[entry_id][1] != before_rows[entry_id][1]
        assert after_rows[entry_id][2] != before_rows[entry_id][2]
        assert after_rows[entry_id][3] == before_rows[entry_id][3]
        assert after_rows[entry_id][4] == before_rows[entry_id][4]

    assert vault.get_entry(first.id).password == "S3cur3-P@ssword!"
    assert vault.get_entry(second.id).password == "Autre-Mdp-!"

    # Le coffre est toujours utilisable avec les nouvelles clés en mémoire.
    third = vault.create_entry(_entry_data(title="Troisième"))
    vault.lock()

    with pytest.raises(InvalidMasterPasswordError):
        vault.unlock(MASTER_PASSWORD)
    vault.unlock(new_password)
    assert {e.id for e in vault.list_entries()} == {first.id, second.id, third.id}
    assert vault.get_entry(third.id).title == "Troisième"


def test_default_vault_path_can_be_overridden(monkeypatch, tmp_path):
    custom = tmp_path / "custom" / "coffre.db"
    monkeypatch.setenv("HIDE_AND_KEEP_VAULT", str(custom))
    assert default_vault_path() == custom
    monkeypatch.delenv("HIDE_AND_KEEP_VAULT")
    assert default_vault_path().name == "vault.db"
    assert default_vault_path().parent.name == ".hide_and_keep"
