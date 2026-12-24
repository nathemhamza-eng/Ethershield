"""Execution : ``python -m src [--vault CHEMIN]``."""

from __future__ import annotations

import argparse
from pathlib import Path

from .gui import main
from .vault import default_vault_path


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="hide-and-keep",
        description=(
            "Hide & Keep — gestionnaire local de mots de passe chiffrés "
            "(scrypt + AES-256-GCM + SQLite)."
        ),
    )
    parser.add_argument(
        "--vault",
        type=Path,
        default=None,
        metavar="CHEMIN",
        help=(
            "Chemin du fichier de coffre SQLite "
            f"(par défaut : {default_vault_path()})."
        ),
    )
    return parser.parse_args()


def run() -> None:
    args = _parse_args()
    main(args.vault)


if __name__ == "__main__":
    run()
