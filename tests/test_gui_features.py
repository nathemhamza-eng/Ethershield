from __future__ import annotations

import pytest

tk = pytest.importorskip("tkinter")

import src.gui as gui_module
from src.audit import audit_entries
from src.backup import read_backup
from src.dialogs import AuditDialog, BackupPasswordDialog, PasswordHistoryDialog
from src.gui import HideAndKeepApp
from src.totp import parse_totp, totp_code

MASTER_PASSWORD = "MotDePasse-Maitre-2026!"
TOTP_SECRET = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"


@pytest.fixture
def app(root, tmp_path):
    application = HideAndKeepApp(root, tmp_path / "vault.db")
    application._master_var.set(MASTER_PASSWORD)
    application._confirm_var.set(MASTER_PASSWORD)
    application._submit_create()
    root.update()
    assert application.vault.is_unlocked
    yield application
    try:
        application._wipe_session()
    except tk.TclError:
        pass


def _fill(app, **values):
    app._new_entry()
    for name, value in values.items():
        getattr(app, f"_var_{name}").set(value)
    app._save_entry()


def test_logo_and_icons_are_loaded(app):
    assert app._icon_images, "l'icône de fenêtre doit être définie"
    assert app._logo(38) is not None
    assert app._logo(38).width() == 38


def test_folder_favorite_filter_and_risk_highlight(app, root):
    _fill(app, title="GitHub", password="q7#Vb!2mZr9@Lw4$Tx8&", folder="Travail")
    _fill(app, title="Banque", password="123456", folder="Perso")
    _fill(app, title="Forum", password="q7#Vb!2mZr9@Lw4$Tx8&")
    root.update()

    assert app._folder_choices == ["Perso", "Travail"]
    assert set(app._filter_chips.buttons) == {
        app.FILTER_ALL, app.FILTER_FAVORITES, app.FILTER_AT_RISK, app.FILTER_WITH_2FA,
    }

    # Banque est faible, GitHub et Forum partagent le même mot de passe.
    assert len(app._at_risk) == 3
    banque = next(e for e in app.vault.list_entries() if e.title == "Banque")
    assert {"risk", "weak"} <= set(app._tree.item(banque.id, "tags"))
    github_id = next(e.id for e in app.vault.list_entries() if e.title == "GitHub")
    assert "reused" in app._tree.item(github_id, "tags")

    app._set_folder_filter("Travail")
    assert [app._tree.item(i, "values")[0] for i in app._tree.get_children()] == ["GitHub"]
    assert "Travail" in app._folder_filter_button.cget("text")
    app._set_folder_filter(app.FOLDER_NONE)
    assert [app._tree.item(i, "values")[0] for i in app._tree.get_children()] == ["Forum"]
    app._set_folder_filter(app.FOLDER_ALL)

    # Favori : activé depuis l'éditeur, persisté immédiatement.
    github = next(e for e in app.vault.list_entries() if e.title == "GitHub")
    app._load_entry(github.id)
    app._var_favorite.set(True)
    app._on_favorite_toggle()
    assert app.vault.get_entry(github.id).favorite
    app._filter_chips.buttons[app.FILTER_FAVORITES].invoke()
    assert app._filter_var.get() == app.FILTER_FAVORITES
    assert [app._tree.item(i, "values")[0] for i in app._tree.get_children()] == ["GitHub"]
    assert "favorite" in app._tree.item(github.id, "tags")

    app._filter_chips.buttons[app.FILTER_AT_RISK].invoke()
    assert len(app._tree.get_children()) == 3
    assert app._count_var.get() == "3 sur 3"
    app._clear_filters()
    assert app._filter_var.get() == app.FILTER_ALL


def test_password_strength_feedback(app):
    _fill(app, title="A", password="Partage-Long-2026!x")
    app._new_entry()
    app._var_password.set("azerty")
    assert "Faible" in app._strength_var.get()
    app._var_password.set("Partage-Long-2026!x")
    assert "réutilisé dans 1 autre entrée" in app._strength_var.get()
    app._var_password.set("")
    assert app._strength_var.get() == ""


def test_totp_code_is_displayed_and_copied(app, root):
    _fill(app, title="GitHub", password="q7#Vb!2mZr9@Lw4$Tx8&", totp=TOTP_SECRET)
    root.update()
    app._update_totp_display()
    shown = app._totp_code_var.get().replace(" ", "")
    assert len(shown) == 6 and shown.isdigit()
    assert app._totp_timer_var.get().endswith(" s")
    assert app._totp_ring._image is not None
    assert "disabled" not in app._totp_copy_button.state()

    app._copy_totp_code()
    assert root.clipboard_get() == totp_code(parse_totp(TOTP_SECRET))
    app.clipboard.clear_if_ours()

    app._var_totp.set("invalide !")
    app._update_totp_display()
    assert app._totp_code_var.get() == ""
    assert "invalide" in app._totp_timer_var.get().lower()
    assert "disabled" in app._totp_copy_button.state()

    app._var_totp.set(TOTP_SECRET)
    app._var_title.set("Titre")
    app._var_totp.set("bad")
    app._save_entry()
    assert "2FA" in app._status_var.get()


def test_history_button_and_dialog(app, root):
    _fill(app, title="GitHub", password="Ancien-Mot-De-Passe-1!")
    assert "disabled" in app._history_button.state()
    app._var_password.set("Nouveau-Mot-De-Passe-2!")
    app._save_entry()
    assert app._history_button.cget("text") == "Historique (1)"
    assert "disabled" not in app._history_button.state()

    entry = app.vault.get_entry(app._current_entry_id)
    dialog = PasswordHistoryDialog(root, entry, app.clipboard)
    values = dialog.tree.item("0", "values")
    assert "Ancien" not in values[0]
    dialog._toggle()
    assert dialog.tree.item("0", "values")[0] == "Ancien-Mot-De-Passe-1!"
    dialog._copy()
    assert root.clipboard_get() == "Ancien-Mot-De-Passe-1!"
    app.clipboard.clear_if_ours()
    dialog._restore()
    assert dialog.result == "Ancien-Mot-De-Passe-1!"


def test_audit_dialog(app, root):
    _fill(app, title="Faible", password="123456")
    _fill(app, title="Bon", password="q7#Vb!2mZr9@Lw4$Tx8&", totp=TOTP_SECRET)
    report = audit_entries(app.vault.list_entries())
    opened = []
    dialog = AuditDialog(root, report, on_open=opened.append)
    assert len(dialog.tree.get_children()) == len(report.issues)
    dialog.set_filter("weak")
    rows = dialog.tree.get_children()
    assert len(rows) == 1
    dialog.tree.selection_set(rows[0])
    dialog._open_selected()
    faible = next(e for e in app.vault.list_entries() if e.title == "Faible")
    assert opened == [faible.id]

    app._select_entry(faible.id)
    assert app._current_entry_id == faible.id
    assert app._var_title.get() == "Faible"


def test_backup_export_and_import_through_gui(app, root, tmp_path, monkeypatch):
    _fill(app, title="GitHub", password="q7#Vb!2mZr9@Lw4$Tx8&", folder="Travail")
    target = tmp_path / "save.hkbak"
    monkeypatch.setattr(gui_module.filedialog, "asksaveasfilename", lambda **kw: str(target))
    monkeypatch.setattr(BackupPasswordDialog, "show", lambda self: (self.destroy(), "Sauvegarde-2026!")[1])
    app._export_backup()
    assert target.exists()
    assert read_backup(target, "Sauvegarde-2026!")[0]["title"] == "GitHub"
    assert "exportée" in app._status_var.get()

    # Import : doublon ignoré.
    monkeypatch.setattr(gui_module.filedialog, "askopenfilename", lambda **kw: str(target))
    app._import_backup()
    assert "1 doublon" in app._status_var.get()
    assert len(app.vault.list_entries()) == 1


def test_csv_import_through_gui(app, root, tmp_path, monkeypatch):
    csv_path = tmp_path / "chrome.csv"
    csv_path.write_text(
        "name,url,username,password\nGitHub,https://github.com,alice,pw-1\n"
        "Forum,https://forum.example,bob,pw-2\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(gui_module.filedialog, "askopenfilename", lambda **kw: str(csv_path))
    monkeypatch.setattr(gui_module, "ask_confirmation", lambda *a, **kw: True)
    app._import_csv()
    assert sorted(e.title for e in app.vault.list_entries()) == ["Forum", "GitHub"]
    assert not csv_path.exists(), "le CSV en clair doit être supprimé après confirmation"
    assert "supprimé" in app._status_var.get()


def test_open_url_only_allows_http(app, monkeypatch):
    opened = []
    monkeypatch.setattr(gui_module.webbrowser, "open", lambda url, new=0: opened.append(url))
    app._var_url.set("github.com")
    app._open_url()
    app._var_url.set("javascript:alert(1)")
    app._open_url()
    app._var_url.set("file:///C:/Windows")
    app._open_url()
    assert opened == ["https://github.com"]


def test_unlock_card_is_full_height_after_locking(app, root):
    """Régression : après verrouillage, la carte de connexion était écrasée."""
    root.deiconify()
    try:
        root.update()
        app._lock()
        root.update()
        stage = app._stage
        _layout, _style, inset, _image, window_id = stage._cards[0]
        height = int(float(stage.itemcget(window_id, "height")))
        assert height >= app._unlock_card.winfo_reqheight() > 100
        assert app._master_entry.winfo_ismapped()
        assert "verrouillé" in app._status_var.get()
    finally:
        root.withdraw()


def _fake_hibp(leaks):
    import hashlib

    def fetch(prefix):
        lines = []
        for password, count in leaks.items():
            digest = hashlib.sha1(password.encode()).hexdigest().upper()
            if digest.startswith(prefix):
                lines.append(f"{digest[5:]}:{count}")
        return "\n".join(lines)

    return fetch


def _wait_for(root, condition, timeout=5.0):
    import time

    deadline = time.time() + timeout
    while time.time() < deadline:
        root.update()
        if condition():
            return
        time.sleep(0.02)
    raise AssertionError("délai dépassé")


def test_breach_check_for_current_password(app, root, monkeypatch):
    monkeypatch.setattr(gui_module, "ask_confirmation", lambda *a, **kw: True)
    app._breach_fetch = _fake_hibp({"azerty123": 12345})
    _fill(app, title="Forum", password="azerty123")
    app._check_password_breach()
    _wait_for(root, lambda: not app._breach_busy)
    assert "12" in app._breach_var.get() and "fuites" in app._breach_var.get()
    entry_id = app._current_entry_id
    assert app._breach_counts == {entry_id: 12345}
    assert {"risk", "weak"} <= set(app._tree.item(entry_id, "tags"))

    app._var_password.set("q7#Vb!2mZr9@Lw4$Tx8&")
    assert app._breach_var.get() == ""
    app._check_password_breach()
    _wait_for(root, lambda: not app._breach_busy)
    assert app._breach_var.get() == "Absent des fuites connues."


def test_breach_check_all_entries_and_errors(app, root, monkeypatch):
    monkeypatch.setattr(gui_module, "ask_confirmation", lambda *a, **kw: True)
    app._breach_fetch = _fake_hibp({"123456": 99})
    _fill(app, title="Faible", password="123456")
    _fill(app, title="Bon", password="q7#Vb!2mZr9@Lw4$Tx8&")
    app._check_all_breaches()
    _wait_for(root, lambda: not app._breach_busy)
    weak_id = next(e.id for e in app.vault.list_entries() if e.title == "Faible")
    assert app._breach_counts[weak_id] == 99
    assert "1 mot(s) de passe trouvé(s)" in app._status_var.get()
    report = audit_entries(app.vault.list_entries(), breach_counts=app._breach_counts)
    dialog = AuditDialog(root, report, can_check_breaches=True)
    assert not dialog._can_check  # déjà vérifié
    dialog.destroy()

    def failing(_prefix):
        from src.breach import BreachCheckError

        raise BreachCheckError("Service injoignable (test).")

    app._breach_fetch = failing
    app._check_all_breaches()
    _wait_for(root, lambda: not app._breach_busy)
    assert "injoignable" in app._status_var.get()

    # Verrouiller efface les résultats et le consentement.
    app._lock()
    assert app._breach_counts is None and app._breach_consent is False


def test_breach_consent_refused_sends_nothing(app, root, monkeypatch):
    sent = []
    monkeypatch.setattr(gui_module, "ask_confirmation", lambda *a, **kw: False)
    app._breach_fetch = lambda prefix: sent.append(prefix) or ""
    _fill(app, title="A", password="q7#Vb!2mZr9@Lw4$Tx8&")
    app._check_password_breach()
    app._check_all_breaches()
    root.update()
    assert sent == [] and not app._breach_busy


def test_lock_stops_totp_timer(app, root):
    assert app._totp_job is not None
    app._lock()
    root.update()
    assert app._totp_job is None
    assert not app.vault.is_unlocked
