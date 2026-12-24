from __future__ import annotations

import math
import string

import pytest

from src.password_generator import (
    AMBIGUOUS_CHARS,
    DIGITS,
    LOWERCASE,
    MAX_LENGTH,
    MIN_LENGTH,
    SYMBOLS,
    UPPERCASE,
    PasswordOptions,
    estimate_password_entropy,
    generate_password,
    password_entropy_bits,
    strength_label,
)


def test_default_password_has_expected_length_and_each_class():
    for _ in range(25):
        password = generate_password()
        assert len(password) == 20
        assert any(char in LOWERCASE for char in password)
        assert any(char in UPPERCASE for char in password)
        assert any(char in DIGITS for char in password)
        assert any(char in SYMBOLS for char in password)
        assert not (set(password) & set(AMBIGUOUS_CHARS))


@pytest.mark.parametrize("length", [MIN_LENGTH, 12, 20, 64, MAX_LENGTH])
def test_length_is_respected(length):
    options = PasswordOptions(length=length)
    password = generate_password(options)
    assert len(password) == length
    assert password_entropy_bits(options) > 0


def test_only_selected_classes_are_used():
    password = generate_password(
        PasswordOptions(
            length=32,
            use_lowercase=False,
            use_uppercase=False,
            use_digits=True,
            use_symbols=False,
        )
    )
    assert len(password) == 32
    assert set(password) <= set(DIGITS)

    symbols_only = generate_password(
        PasswordOptions(
            length=16,
            use_lowercase=False,
            use_uppercase=False,
            use_digits=False,
            use_symbols=True,
        )
    )
    assert set(symbols_only) <= set(SYMBOLS)


def test_avoid_ambiguous_filters_ambiguous_characters():
    for _ in range(30):
        password = generate_password(
            PasswordOptions(
                length=128,
                use_lowercase=True,
                use_uppercase=True,
                use_digits=True,
                use_symbols=True,
                avoid_ambiguous=True,
            )
        )
        assert not (set(password) & set(AMBIGUOUS_CHARS))


def test_avoid_ambiguous_false_keeps_full_alphabet_possible():
    # Le tirage reste aléatoire : on vérifie seulement que l'alphabet complet
    # est autorisé et que la génération fonctionne.
    passwords = {
        generate_password(
            PasswordOptions(
                length=64,
                use_lowercase=True,
                use_uppercase=True,
                use_digits=True,
                use_symbols=False,
                avoid_ambiguous=False,
            )
        )
        for _ in range(10)
    }
    assert all(len(password) == 64 for password in passwords)
    assert len(passwords) == 10
    with_ambiguous = "".join(passwords)
    assert set(with_ambiguous) <= set(LOWERCASE + UPPERCASE + DIGITS)


def test_passwords_are_unique_and_suitably_random():
    passwords = {generate_password() for _ in range(100)}
    assert len(passwords) == 100


def test_invalid_options_raise_value_error():
    with pytest.raises(ValueError):
        generate_password(PasswordOptions(length=MIN_LENGTH - 1))
    with pytest.raises(ValueError):
        generate_password(PasswordOptions(length=MAX_LENGTH + 1))
    with pytest.raises(ValueError):
        generate_password(PasswordOptions(length=True))  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        generate_password(
            PasswordOptions(
                use_lowercase=False,
                use_uppercase=False,
                use_digits=False,
                use_symbols=False,
            )
        )
    # 4 catégories activées mais longueur 3 -> impossible d'en garantir une de chaque
    with pytest.raises(ValueError):
        generate_password(PasswordOptions(length=3))
    with pytest.raises(ValueError):
        password_entropy_bits(PasswordOptions(length=1))


def test_entropy_estimation_and_labels():
    options = PasswordOptions(length=20)
    bits = password_entropy_bits(options)
    expected_alphabet = sum(
        len(set(pool) - set(AMBIGUOUS_CHARS))
        for pool in (LOWERCASE, UPPERCASE, DIGITS, SYMBOLS)
    )
    expected = 20 * math.log2(expected_alphabet)
    assert bits == pytest.approx(expected)
    assert expected_alphabet > 0

    assert password_entropy_bits(PasswordOptions(length=12, use_symbols=False)) < bits

    assert strength_label(0) == "Très faible"
    assert strength_label(44) == "Très faible"
    assert strength_label(45) == "Faible"
    assert strength_label(65) == "Moyen"
    assert strength_label(85) == "Fort"
    assert strength_label(110) == "Très fort"

    assert estimate_password_entropy("") == 0.0
    assert estimate_password_entropy("abcdefgh") > 0
    assert estimate_password_entropy("Abcdefgh1!") > estimate_password_entropy("abcdefgh")
    assert estimate_password_entropy("éééé") > 0
