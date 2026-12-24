"""Fonctionnalités avancées : dossiers, favoris, 2FA, historique, audit, import/export."""

from __future__ import annotations

import json
import struct
import zlib
from datetime import datetime, timedelta, timezone

import pytest

from src.audit import audit_entries, password_weakness, score_label
from src.backup import BackupError, export_backup, parse_csv, read_backup, read_csv_file
from src.crypto import KdfParams
from src.logo import logo_png
from src.vault import MAX_PASSWORD_HISTORY, EntryValidationError, Vault
from tests.conftest import MASTER_PASSWORD

TOTP_SECRET = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
STRONG = "q7#Vb!2mZr9@Lw4$Tx8&"


def _data(**overrides):
    data = {"title": "GitHub", "username": "alice", "password": STRONG, "url": "https://github.com"}
    data.update(overrides)
    return data


# ----------------------------------------------------------------- vault


def test_new_fields_are_encrypted_and_persisted(unlocked_vault, vault_path, fast_kdf):
    entry = unlocked_vault.create_entry(
        _data(folder="Travail", favorite=True, totp=TOTP_SECRET.lower())
    )
    assert entry.folder == "Travail"
    assert entry.favorite is True
    assert entry.totp == TOTP_SECRET
    assert entry.has_totp
    assert TOTP_SECRET not in repr(entry)

    raw = vault_path.read_bytes()
    assert b"Travail" not in raw
    assert TOTP_SECRET.encode() not in raw

    unlocked_vault.lock()
    reopened = Vault(vault_path, kdf_params=fast_kdf)
    reopened.unlock(MASTER_PASSWORD)
    again = reopened.get_entry(entry.id)
    assert (again.folder, again.favorite, again.totp) == ("Travail", True, TOTP_SECRET)


def test_invalid_new_fields_are_rejected(unlocked_vault):
    with pytest.raises(EntryValidationError, match="2FA"):
        unlocked_vault.create_entry(_data(totp="pas une clé !"))
    with pytest.raises(EntryValidationError):
        unlocked_vault.create_entry(_data(favorite="oui"))
    with pytest.raises(EntryValidationError):
        unlocked_vault.create_entry(_data(folder="x" * 101))


def test_folders_search_and_favorites(unlocked_vault):
    first = unlocked_vault.create_entry(_data(title="GitHub", folder="Travail"))
    unlocked_vault.create_entry(_data(title="Banque", folder="Perso"))
    unlocked_vault.create_entry(_data(title="Forum"))
    assert unlocked_vault.folders() == ["Perso", "Travail"]
    assert [e.title for e in unlocked_vault.search("travail")] == ["GitHub"]

    favorite = unlocked_vault.set_favorite(first.id, True)
    assert favorite.favorite and favorite.password_history == ()
    assert unlocked_vault.get_entry(first.id).favorite
    assert not unlocked_vault.set_favorite(first.id, False).favorite


def test_password_history_is_kept_and_bounded(vault_path, fast_kdf):
    ticks = iter(f"2026-01-{day:02d}T10:00:00+00:00" for day in range(1, 30))
    vault = Vault(vault_path, kdf_params=fast_kdf, clock=lambda: next(ticks))
    vault.initialize(MASTER_PASSWORD)
    vault.unlock(MASTER_PASSWORD)
    entry = vault.create_entry(_data(password="Mot-de-passe-0!"))
    assert entry.password_changed_at == entry.created_at

    # Une modification sans changement de mot de passe n'ajoute rien.
    entry = vault.update_entry(entry.id, _data(password="Mot-de-passe-0!", notes="x"))
    assert entry.password_history == ()

    for index in range(1, 13):
        entry = vault.update_entry(
            entry.id,
            _data(password=f"Mot-de-passe-{index}!", password_history=[{"password": "x", "changed_at": "y"}]),
        )
    assert len(entry.password_history) == MAX_PASSWORD_HISTORY
    assert entry.password_history[0].password == "Mot-de-passe-11!"
    assert entry.password_history[-1].password == "Mot-de-passe-2!"
    assert entry.password_changed_at == entry.password_history[0].changed_at
    assert "Mot-de-passe-11!" not in repr(entry.password_history[0])

    vault.lock()
    vault.unlock(MASTER_PASSWORD)
    assert vault.get_entry(entry.id).password_history == entry.password_history

    # Le changement de mot de passe maître conserve l'historique.
    vault.change_master_password(MASTER_PASSWORD, "Nouveau-Maitre-2027!")
    vault.lock()
    vault.unlock("Nouveau-Maitre-2027!")
    assert vault.get_entry(entry.id).password_history == entry.password_history


def test_import_entries_skips_duplicates_and_invalid(unlocked_vault, vault_path, fast_kdf):
    unlocked_vault.create_entry(_data())
    result = unlocked_vault.import_entries(
        [
            _data(),  # doublon
            _data(title="github", url="HTTPS://GITHUB.COM"),  # doublon (casse)
            _data(title="Neuf", created_at="2020-05-01T00:00:00+00:00"),
            _data(title="Neuf"),  # doublon interne
            {"title": "Sans mot de passe"},
            {"title": "", "password": "x"},
        ]
    )
    assert (result.imported, result.duplicates, result.invalid) == (1, 3, 2)
    imported = [e for e in unlocked_vault.list_entries() if e.title == "Neuf"][0]
    assert imported.created_at == "2020-05-01T00:00:00+00:00"
    assert unlocked_vault.import_entries([]).imported == 0

    unlocked_vault.lock()
    reopened = Vault(vault_path, kdf_params=fast_kdf)
    reopened.unlock(MASTER_PASSWORD)
    assert len(reopened.list_entries()) == 2


def test_legacy_payload_without_new_fields_is_still_readable(unlocked_vault, vault_path, fast_kdf):
    entry = unlocked_vault.create_entry(_data())
    # Ré-écrit l'entrée au format historique (5 champs seulement).
    legacy = {"title": "Ancien", "username": "", "password": "abc", "url": "", "notes": ""}
    nonce, ciphertext = unlocked_vault._encrypt_entry_payload(entry.id, legacy)
    import sqlite3

    from src.crypto import compute_index_mac

    conn = sqlite3.connect(str(vault_path))
    try:
        conn.execute("UPDATE entries SET nonce=?, ciphertext=? WHERE id=?", (nonce, ciphertext, entry.id))
        rows = conn.execute("SELECT id, nonce, ciphertext, created_at, updated_at FROM entries").fetchall()
        conn.execute(
            "UPDATE meta SET value=? WHERE key='index_mac'",
            (compute_index_mac(unlocked_vault._mac_key, rows),),
        )
        conn.commit()
    finally:
        conn.close()
    unlocked_vault.lock()
    reopened = Vault(vault_path, kdf_params=fast_kdf)
    reopened.unlock(MASTER_PASSWORD)
    loaded = reopened.get_entry(entry.id)
    assert (loaded.title, loaded.folder, loaded.favorite, loaded.totp) == ("Ancien", "", False, "")


# ----------------------------------------------------------------- audit


def test_password_weakness_rules():
    assert password_weakness("azerty") is not None
    assert password_weakness("aaaaaaaaaaaaaaaa") is not None
    assert password_weakness("abcdefghijklmnop") is not None
    assert password_weakness("Court1!") is not None
    assert password_weakness(STRONG) is None


def test_audit_report(unlocked_vault):
    now = datetime(2027, 6, 1, tzinfo=timezone.utc)
    old_date = (now - timedelta(days=400)).isoformat()
    weak = unlocked_vault.create_entry(_data(title="Faible", password="123456"))
    reused_a = unlocked_vault.create_entry(_data(title="A", password="Partage-Long-2026!x"))
    reused_b = unlocked_vault.create_entry(_data(title="B", password="Partage-Long-2026!x"))
    good = unlocked_vault.create_entry(_data(title="Bon", totp=TOTP_SECRET))
    unlocked_vault.import_entries([_data(title="Vieux", password="Xy9#kL2@pQ7!mN4$", created_at=old_date)])

    report = audit_entries(unlocked_vault.list_entries(), now=now)
    old = [e for e in unlocked_vault.list_entries() if e.title == "Vieux"][0]
    assert report.total == 5
    assert set(report.weak) == {weak.id}
    assert set(report.reused) == {reused_a.id, reused_b.id}
    assert set(report.old) >= {old.id}
    assert good.id not in report.without_2fa
    assert report.at_risk == {weak.id, reused_a.id, reused_b.id}
    assert 0 < report.score < 100
    assert report.issues[0].kind == "weak"
    assert audit_entries([]).score == 100
    assert score_label(95) == "Excellent" and score_label(10) == "Critique"


# ---------------------------------------------------------------- backup


def test_backup_roundtrip_and_tamper_detection(unlocked_vault, tmp_path, fast_kdf):
    unlocked_vault.create_entry(_data(folder="Travail", totp=TOTP_SECRET, favorite=True))
    unlocked_vault.update_entry(unlocked_vault.list_entries()[0].id, _data(password="Nouveau-2026!!", folder="Travail"))
    backup = tmp_path / "save.hkbak"
    count = export_backup(unlocked_vault.list_entries(), backup, "Sauvegarde-2026!", kdf_params=fast_kdf)
    assert count == 1
    raw = backup.read_bytes()
    for secret in (b"Nouveau-2026!!", b"Travail", TOTP_SECRET.encode(), b"GitHub"):
        assert secret not in raw

    items = read_backup(backup, "Sauvegarde-2026!")
    assert items[0]["password"] == "Nouveau-2026!!"
    assert items[0]["password_history"][0]["password"] == STRONG

    with pytest.raises(BackupError, match="incorrect"):
        read_backup(backup, "mauvais-mot-de-passe")

    document = json.loads(raw)
    document["created_at"] = "2000-01-01T00:00:00+00:00"
    backup.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(BackupError):
        read_backup(backup, "Sauvegarde-2026!")

    backup.write_text("pas du json", encoding="utf-8")
    with pytest.raises(BackupError):
        read_backup(backup, "Sauvegarde-2026!")
    with pytest.raises(BackupError):
        export_backup([], tmp_path / "x.hkbak", "court")


def test_backup_restore_into_new_vault(unlocked_vault, tmp_path, fast_kdf):
    unlocked_vault.create_entry(_data(title="Un"))
    unlocked_vault.create_entry(_data(title="Deux", password="Autre-Long-2026!"))
    backup = tmp_path / "save.hkbak"
    export_backup(unlocked_vault.list_entries(), backup, "Sauvegarde-2026!", kdf_params=fast_kdf)

    other = Vault(tmp_path / "other.db", kdf_params=fast_kdf)
    other.initialize("Autre-Maitre-2026!")
    other.unlock("Autre-Maitre-2026!")
    result = other.import_entries(read_backup(backup, "Sauvegarde-2026!"))
    assert result.imported == 2
    assert other.import_entries(read_backup(backup, "Sauvegarde-2026!")).duplicates == 2
    assert sorted(e.title for e in other.list_entries()) == ["Deux", "Un"]


def test_parse_csv_formats(tmp_path):
    chrome = "name,url,username,password,note\nGitHub,https://github.com,alice,pw1,hello\n"
    items = parse_csv(chrome)
    assert items == [{"title": "GitHub", "url": "https://github.com", "username": "alice",
                      "password": "pw1", "notes": "hello", "totp": ""}]

    bitwarden = (
        "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n"
        f"Travail,1,login,Jira,,,0,https://jira.example,bob,pw2,{TOTP_SECRET}\n"
        "Perso,,login,,,,0,https://forum.example/login,carol,pw3,invalid!\n"
    )
    items = parse_csv(bitwarden)
    assert items[0]["folder"] == "Travail" and items[0]["totp"] == TOTP_SECRET
    assert items[1]["title"] == "forum.example" and items[1]["totp"] == ""

    keeper = "Perso,Banque,client,pw4,https://banque.example,notes\n"
    items = parse_csv(keeper)
    assert items[0]["folder"] == "Perso" and items[0]["title"] == "Banque"
    assert items[0]["password"] == "pw4"

    semicolon = "Titre;Identifiant;Mot de passe;URL\nSite;dave;pw5;site.example\n"
    assert parse_csv(semicolon)[0]["password"] == "pw5"
    assert parse_csv("") == []

    path = tmp_path / "export.csv"
    path.write_bytes(("\ufeff" + chrome).encode("utf-8"))
    assert read_csv_file(path)[0]["title"] == "GitHub"


# ------------------------------------------------------------------ logo


def test_logo_is_valid_png_with_transparency():
    data = logo_png(32)
    assert data.startswith(b"\x89PNG\r\n\x1a\n")
    width, height, depth, color_type = struct.unpack(">IIBB", data[16:26])
    assert (width, height, depth, color_type) == (32, 32, 8, 6)
    idat = data.index(b"IDAT")
    length = struct.unpack(">I", data[idat - 4 : idat])[0]
    pixels = zlib.decompress(data[idat + 4 : idat + 4 + length])
    alphas = [pixels[row * (32 * 4 + 1) + 1 + col * 4 + 3] for row in range(32) for col in range(32)]
    assert min(alphas) == 0 and max(alphas) == 255
    assert logo_png(32) is logo_png(32)  # cache
