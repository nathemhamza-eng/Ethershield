from __future__ import annotations

import pytest

from src.crypto import KdfParams
from src.vault import Vault

MASTER_PASSWORD = "Correct-Horse-Battery-Staple-2026!"


@pytest.fixture
def fast_kdf() -> KdfParams:
    return KdfParams(n=2**14, r=8, p=1)


@pytest.fixture
def vault_path(tmp_path):
    return tmp_path / "vault.db"


@pytest.fixture
def vault(vault_path, fast_kdf) -> Vault:
    return Vault(vault_path, kdf_params=fast_kdf)


@pytest.fixture
def unlocked_vault(vault) -> Vault:
    vault.initialize(MASTER_PASSWORD)
    vault.unlock(MASTER_PASSWORD)
    yield vault
    vault.lock()


_GLOBAL_SEQUENCES = (
    "<Any-KeyPress>", "<Any-ButtonPress>", "<Control-f>", "<Control-n>",
    "<Control-l>", "<Control-g>",
)


@pytest.fixture(scope="session")
def _session_tk():
    """Une seule racine Tk pour toute la session.

    Créer et détruire de nombreuses instances ``tk.Tk()`` dans le même processus
    échoue parfois sous Windows (« Can't find a usable tk.tcl »).
    """
    tk = pytest.importorskip("tkinter")
    try:
        root = tk.Tk()
    except tk.TclError as exc:  # pragma: no cover - environnement sans affichage
        pytest.skip(f"Tkinter indisponible : {exc}")
    root.withdraw()
    yield root
    try:
        root.destroy()
    except tk.TclError:
        pass


@pytest.fixture
def root(_session_tk):
    """Racine Tk partagée, nettoyée après chaque test."""
    import tkinter as tk

    yield _session_tk
    for sequence in _GLOBAL_SEQUENCES:
        _session_tk.unbind_all(sequence)
    for child in _session_tk.winfo_children():
        try:
            child.destroy()
        except tk.TclError:
            pass
    for job in _session_tk.tk.call("after", "info"):
        try:
            _session_tk.after_cancel(job)
        except tk.TclError:
            pass
    try:
        _session_tk.clipboard_clear()
    except tk.TclError:
        pass
    _session_tk.update()
