from __future__ import annotations

import hashlib

import pytest

from src.audit import audit_entries
from src.breach import BreachChecker, BreachCheckError, count_in_range, fetch_range, sha1_hex


def fake_service(leaks: dict[str, int], calls: list[str]):
    """Service HIBP simulé : renvoie les suffixes connus + des leurres."""

    def fetch(prefix: str) -> str:
        calls.append(prefix)
        lines = ["0000000000000000000000000000000000A:0"]  # remplissage (padding)
        for password, count in leaks.items():
            digest = hashlib.sha1(password.encode()).hexdigest().upper()
            if digest.startswith(prefix):
                lines.append(f"{digest[5:]}:{count}")
        return "\r\n".join(lines)

    return fetch


def test_sha1_and_range_parsing():
    assert sha1_hex("password") == "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8"
    body = "1E4C9B93F3F0682250B6CF8331B7EE68FD8:3861493\r\nABCDEF:0\r\n"
    assert count_in_range(body, "1e4c9b93f3f0682250b6cf8331b7ee68fd8") == 3861493
    assert count_in_range(body, "FFFF") == 0
    with pytest.raises(BreachCheckError):
        count_in_range("ABC:not-a-number", "ABC")


def test_only_the_hash_prefix_is_sent():
    calls: list[str] = []
    checker = BreachChecker(fake_service({"123456": 37359195}, calls))
    assert checker.count("123456") == 37359195
    assert checker.count("q7#Vb!2mZr9@Lw4$Tx8&") == 0
    assert calls == [sha1_hex("123456")[:5], sha1_hex("q7#Vb!2mZr9@Lw4$Tx8&")[:5]]
    assert all(len(prefix) == 5 for prefix in calls)
    assert "123456" not in "".join(calls)


def test_count_many_reuses_ranges_and_reports_progress():
    calls: list[str] = []
    progress: list[tuple[int, int]] = []
    checker = BreachChecker(fake_service({"azerty": 500}, calls))
    results = checker.count_many(
        [("a", "azerty"), ("b", "azerty"), ("c", "Unique-Long-2026!")],
        progress=lambda done, total: progress.append((done, total)),
    )
    assert results == {"a": 500, "b": 500, "c": 0}
    assert len(calls) == 2  # même préfixe interrogé une seule fois
    assert progress == [(1, 3), (2, 3), (3, 3)]


def test_fetch_range_validates_prefix():
    with pytest.raises(ValueError):
        fetch_range("XYZ12")
    with pytest.raises(ValueError):
        fetch_range("ABC")


def test_audit_includes_breached_entries(unlocked_vault):
    leaked = unlocked_vault.create_entry({"title": "Vieux", "password": "Correct-Horse-2010!x"})
    safe = unlocked_vault.create_entry({"title": "Sûr", "password": "q7#Vb!2mZr9@Lw4$Tx8&"})
    entries = unlocked_vault.list_entries()
    unchecked = audit_entries(entries)
    assert unchecked.breach_checked is False and unchecked.breached == ()
    checked = audit_entries(entries, breach_counts={leaked.id: 42, safe.id: 0})
    assert checked.breach_checked is True
    assert checked.breached == (leaked.id,)
    assert leaked.id in checked.at_risk and safe.id not in checked.at_risk
    assert checked.issues[0].kind == "breached"
    assert "42" in checked.issues[0].detail
    assert checked.score < unchecked.score
