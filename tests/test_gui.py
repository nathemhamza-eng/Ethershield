from __future__ import annotations

import sqlite3

import pytest

tk = pytest.importorskip("tkinter")

from src.gui import (
    ChangeMasterPasswordDialog,
    HideAndKeepApp,
    PasswordGeneratorDialog,
)
from src.password_generator import MIN_LENGTH

MASTER_PASSWORD = "MotDePasse-Maitre-2026!"
NEW_PASSWORD = "Nouveau-Mot-De-Passe-Maitre-2027!"


@pytest.fixture
def app(root, tmp_path):
    application = HideAndKeepApp(root, tmp_path / "vault.db")
    root.update()
    yield application
    try:
        application._wipe_session()
    except tk.TclError:
        pass


def _create_and_unlock(app, root):
    assert app._master_var is not None
    app._master_var.set(MASTER_PASSWORD)
    app._confirm_var.set(MASTER_PASSWORD)
    app._submit_create()
    root.update()
    assert app.vault.is_unlocked
    assert app._tree is not None


def test_gui_create_add_update_search_delete(app, root, tmp_path):
    _create_and_unlock(app, root)
    vault_file = tmp_path / "vault.db"
    assert vault_file.exists()
    assert MASTER_PASSWORD.encode() not in vault_file.read_bytes()

    # Création d'une entrée via le formulaire.
    app._var_title.set("GitHub")
    app._var_username.set("alice@example.com")
    app._var_password.set("S3cur3-P@ssword!")
    app._var_url.set("https://github.com")
    app._notes_text.insert("1.0", "Compte professionnel")
    app._save_entry()
    root.update()
    entries = app.vault.list_entries()
    assert len(entries) == 1
    assert entries[0].title == "GitHub"
    assert app._current_entry_id == entries[0].id
    assert app._editor_heading_var.get() == "Modifier l'entrée"
    assert "disabled" not in app._delete_button.state()
    assert len(app._tree.get_children()) == 1

    # Modification : l'entrée reste sélectionnée et le titre est mis à jour.
    app._var_title.set("GitHub Pro")
    app._save_entry()
    root.update()
    entries = app.vault.list_entries()
    assert len(entries) == 1
    assert entries[0].title == "GitHub Pro"
    assert "GitHub Pro" in app._status_var.get()
    assert "mise à jour" in app._status_var.get()

    # Validation : titre vide refusé, statut en erreur.
    app._var_title.set("   ")
    app._save_entry()
    root.update()
    assert "Titre" in app._status_var.get()
    app._var_title.set("GitHub Pro")

    # Recherche.
    app._search_var.set("github")
    root.update()
    assert len(app._tree.get_children()) == 1
    app._search_var.set("inexistant")
    root.update()
    assert len(app._tree.get_children()) == 0
    app._search_var.set("")
    root.update()
    assert len(app._tree.get_children()) == 1

    # Nouvelle entrée : formulaire réinitialisé.
    app._new_entry()
    root.update()
    assert app._current_entry_id is None
    assert app._var_title.get() == ""
    assert "disabled" in app._delete_button.state()

    # Copie du mot de passe dans le presse-papiers.
    app._var_title.set("Banque")
    app._var_password.set("Banque-Secret-2026!")
    app._save_entry()
    root.update()
    app._copy_password()
    root.update()
    assert root.clipboard_get() == "Banque-Secret-2026!"
    app.clipboard.clear_if_ours()

    # Suppression (confirmation simulée).
    import src.gui as gui_module

    original_confirm = gui_module.ask_confirmation
    gui_module.ask_confirmation = lambda *args, **kwargs: True
    try:
        app._delete_entry()
        root.update()
    finally:
        gui_module.ask_confirmation = original_confirm
    assert [entry.title for entry in app.vault.list_entries()] == ["GitHub Pro"]
    assert app._current_entry_id is None

    # Verrouillage / mauvais mot de passe / bon mot de passe.
    app._lock("verrouillage de test")
    root.update()
    assert not app.vault.is_unlocked
    assert app._master_var is not None
    assert "verrouillage de test" in app._status_var.get()

    app._master_var.set("mauvais")
    app._submit_unlock()
    root.update()
    assert not app.vault.is_unlocked
    assert "incorrect" in app._unlock_error_label.cget("text")

    app._master_var.set(MASTER_PASSWORD)
    app._submit_unlock()
    root.update()
    assert app.vault.is_unlocked
    assert app._tree is not None
    assert len(app._tree.get_children()) == 1


def test_gui_detects_tampered_database_on_unlock(app, root, tmp_path):
    _create_and_unlock(app, root)
    app._var_title.set("Entrée")
    app._var_password.set("MotDePasse-Entrée-2026!")
    app._save_entry()
    root.update()
    app._lock()
    root.update()

    conn = sqlite3.connect(str(tmp_path / "vault.db"))
    try:
        conn.execute("UPDATE meta SET value = ? WHERE key = 'index_mac'", ("0" * 64,))
        conn.commit()
    finally:
        conn.close()

    app._master_var.set(MASTER_PASSWORD)
    app._submit_unlock()
    root.update()
    assert not app.vault.is_unlocked
    assert "falsifiée" in app._unlock_error_label.cget("text")


def test_password_generator_dialog_logic(app, root):
    dialog = PasswordGeneratorDialog(root, app.clipboard)
    try:
        assert len(dialog._current_password) == 20
        assert "disabled" not in dialog._use_button.state()

        dialog._length_var.set("12")
        dialog._regenerate()
        assert len(dialog._current_password) == 12
        assert "bits d'entropie" in dialog._strength_var.get()

        # Longueur invalide -> message d'erreur et boutons désactivés.
        dialog._length_var.set("3")
        dialog._regenerate()
        assert dialog._current_password == ""
        assert dialog._error_var.get()
        assert "disabled" in dialog._use_button.state()

        # Aucune catégorie -> erreur.
        dialog._length_var.set("16")
        dialog._lower_var.set(False)
        dialog._upper_var.set(False)
        dialog._digits_var.set(False)
        dialog._symbols_var.set(False)
        dialog._regenerate()
        assert dialog._error_var.get()

        # Options valides -> résultat utilisable et copiable.
        dialog._lower_var.set(True)
        dialog._digits_var.set(True)
        dialog._regenerate()
        assert dialog._error_var.get() == ""
        assert len(dialog._current_password) == 16
        dialog._copy()
        root.update()
        assert root.clipboard_get() == dialog._current_password
        app.clipboard.clear_if_ours()
        dialog._use()
        assert dialog.result == dialog._current_password
    finally:
        try:
            dialog.destroy()
        except tk.TclError:
            pass


def test_generator_result_can_be_used_in_form(app, root):
    _create_and_unlock(app, root)
    dialog = PasswordGeneratorDialog(root, app.clipboard)
    try:
        dialog._length_var.set("24")
        dialog._regenerate()
        generated = dialog._current_password
    finally:
        dialog.destroy()
    # Simule la valeur retournée par show() dans _open_generator.
    app._var_password.set(generated)
    app._show_password_var.set(True)
    app._apply_password_visibility()
    assert app._var_password.get() == generated
    assert len(generated) == 24


def test_change_master_password_dialog_logic(app, root):
    _create_and_unlock(app, root)
    app._var_title.set("Entrée")
    app._var_password.set("Secret-Entrée-2026!")
    app._save_entry()
    root.update()

    dialog = ChangeMasterPasswordDialog(root, app.vault)
    try:
        # Confirmation différente -> refus, aucune modification.
        dialog._current_var.set(MASTER_PASSWORD)
        dialog._new_var.set(NEW_PASSWORD)
        dialog._confirm_var.set("autre-chose-2027!")
        dialog._submit()
        assert dialog.changed is False
        assert dialog._error_var.get()

        # Mauvais mot de passe actuel -> erreur du coffre.
        dialog._current_var.set("mauvais")
        dialog._confirm_var.set(NEW_PASSWORD)
        dialog._submit()
        assert dialog.changed is False
        assert "incorrect" in dialog._error_var.get()

        # Cas valide.
        dialog._current_var.set(MASTER_PASSWORD)
        dialog._submit()
        assert dialog.changed is True
    finally:
        try:
            dialog.destroy()
        except tk.TclError:
            pass

    app._lock()
    root.update()
    app._master_var.set(MASTER_PASSWORD)
    app._submit_unlock()
    root.update()
    assert not app.vault.is_unlocked
    app._master_var.set(NEW_PASSWORD)
    app._submit_unlock()
    root.update()
    assert app.vault.is_unlocked
    assert [entry.title for entry in app.vault.list_entries()] == ["Entrée"]
    assert app.vault.list_entries()[0].password == "Secret-Entrée-2026!"


def test_generator_dialog_min_length_constant(app, root):
    dialog = PasswordGeneratorDialog(root, app.clipboard)
    try:
        dialog._length_var.set(str(MIN_LENGTH))
        dialog._regenerate()
        assert len(dialog._current_password) == MIN_LENGTH
    finally:
        dialog.destroy()
