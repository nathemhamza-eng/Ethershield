"""Audit de sécurité du coffre (mots de passe faibles, réutilisés, anciens…).

L'analyse est effectuée uniquement en mémoire, sur les entrées déchiffrées.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .password_generator import estimate_password_entropy, strength_label
from .vault import Entry

WEAK_ENTROPY_BITS = 60
MIN_RECOMMENDED_LENGTH = 12
OLD_PASSWORD_DAYS = 365

# Petit échantillon des mots de passe les plus fréquents dans les fuites publiques.
COMMON_PASSWORDS = frozenset(
    {
        "123456", "123456789", "12345678", "12345", "1234567", "1234567890",
        "password", "password1", "password123", "motdepasse", "azerty",
        "azertyuiop", "qwerty", "qwertyuiop", "111111", "000000", "123123",
        "abc123", "iloveyou", "admin", "admin123", "welcome", "letmein",
        "monkey", "dragon", "football", "soleil", "doudou", "loulou",
        "marseille", "bonjour", "chocolat", "sunshine", "princess", "master",
        "p@ssw0rd", "passw0rd", "azerty123", "qwerty123", "1q2w3e4r",
    }
)


@dataclass(frozen=True)
class PasswordIssue:
    entry_id: str
    title: str
    kind: str  # "weak" | "reused" | "old" | "no_2fa"
    detail: str


@dataclass(frozen=True)
class AuditReport:
    total: int
    score: int
    weak: tuple[str, ...]
    reused: tuple[str, ...]
    old: tuple[str, ...]
    without_2fa: tuple[str, ...]
    issues: tuple[PasswordIssue, ...] = field(default_factory=tuple)
    breached: tuple[str, ...] = ()
    breach_checked: bool = False

    @property
    def at_risk(self) -> frozenset[str]:
        return frozenset(self.weak) | frozenset(self.reused) | frozenset(self.breached)


ISSUE_LABELS = {
    "breached": "Mot de passe divulgué",
    "weak": "Mot de passe faible",
    "reused": "Mot de passe réutilisé",
    "old": "Mot de passe ancien",
    "no_2fa": "Sans double authentification",
}


def _has_simple_pattern(password: str) -> bool:
    lowered = password.casefold()
    if len(set(lowered)) <= 2:
        return True
    sequences = ("0123456789", "abcdefghijklmnopqrstuvwxyz", "azertyuiop", "qwertyuiop")
    return any(lowered in sequence or lowered[::-1] in sequence for sequence in sequences)


def password_weakness(password: str) -> str | None:
    """Retourne la raison pour laquelle un mot de passe est faible, ou ``None``."""
    if password.casefold() in COMMON_PASSWORDS:
        return "fait partie des mots de passe les plus courants"
    if _has_simple_pattern(password):
        return "suite ou répétition de caractères trop simple"
    if len(password) < MIN_RECOMMENDED_LENGTH:
        return f"moins de {MIN_RECOMMENDED_LENGTH} caractères"
    bits = estimate_password_entropy(password)
    if bits < WEAK_ENTROPY_BITS:
        return f"force {strength_label(bits).lower()} ({bits:.0f} bits)"
    return None


def _parse_timestamp(value: str) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def password_age_days(entry: Entry, now: datetime | None = None) -> int | None:
    changed = _parse_timestamp(entry.password_changed_at)
    if changed is None:
        return None
    now = now or datetime.now(timezone.utc)
    return max(0, (now - changed).days)


def reuse_counts(entries: list[Entry]) -> dict[str, int]:
    """Nombre d'entrées partageant le mot de passe de chaque entrée."""
    groups: dict[str, list[str]] = defaultdict(list)
    for entry in entries:
        groups[entry.password].append(entry.id)
    return {entry.id: len(groups[entry.password]) for entry in entries}


def audit_entries(
    entries: list[Entry],
    now: datetime | None = None,
    breach_counts: dict[str, int] | None = None,
) -> AuditReport:
    """Analyse les entrées et calcule un score de sécurité de 0 à 100.

    ``breach_counts`` (facultatif) : ``{id d'entrée: nombre d'apparitions dans
    des fuites}``, issu d'une vérification Have I Been Pwned.
    """
    now = now or datetime.now(timezone.utc)
    reuse = reuse_counts(entries)
    weak: list[str] = []
    reused: list[str] = []
    old: list[str] = []
    without_2fa: list[str] = []
    breached: list[str] = []
    issues: list[PasswordIssue] = []

    for entry in entries:
        seen = (breach_counts or {}).get(entry.id, 0)
        if seen > 0:
            breached.append(entry.id)
            issues.append(
                PasswordIssue(
                    entry.id, entry.title, "breached",
                    f"vu {seen:,} fois dans des fuites publiques".replace(",", "\u202f"),
                )
            )
        reason = password_weakness(entry.password)
        if reason:
            weak.append(entry.id)
            issues.append(PasswordIssue(entry.id, entry.title, "weak", reason))
        if reuse[entry.id] > 1:
            reused.append(entry.id)
            others = reuse[entry.id] - 1
            issues.append(
                PasswordIssue(
                    entry.id,
                    entry.title,
                    "reused",
                    f"identique à {others} autre{'s' if others > 1 else ''} entrée{'s' if others > 1 else ''}",
                )
            )
        age = password_age_days(entry, now)
        if age is not None and age >= OLD_PASSWORD_DAYS:
            old.append(entry.id)
            issues.append(
                PasswordIssue(entry.id, entry.title, "old", f"inchangé depuis {age} jours")
            )
        if not entry.has_totp:
            without_2fa.append(entry.id)
            issues.append(
                PasswordIssue(entry.id, entry.title, "no_2fa", "aucune clé 2FA enregistrée")
            )

    total = len(entries)
    if total == 0:
        score = 100
    else:
        points = 0.0
        weak_set, reused_set, old_set = set(weak), set(reused), set(old)
        breached_set = set(breached)
        for entry in entries:
            entry_points = 1.0
            if entry.id in breached_set:
                entry_points -= 0.8
            if entry.id in weak_set:
                entry_points -= 0.6
            if entry.id in reused_set:
                entry_points -= 0.4
            if entry.id in old_set:
                entry_points -= 0.1
            points += max(0.0, entry_points)
        score = round(100 * points / total)

    order = {"breached": 0, "weak": 1, "reused": 2, "old": 3, "no_2fa": 4}
    issues.sort(key=lambda issue: (order[issue.kind], issue.title.casefold()))
    return AuditReport(
        total=total,
        score=score,
        weak=tuple(weak),
        reused=tuple(reused),
        old=tuple(old),
        without_2fa=tuple(without_2fa),
        issues=tuple(issues),
        breached=tuple(breached),
        breach_checked=breach_counts is not None,
    )


def score_label(score: int) -> str:
    if score >= 90:
        return "Excellent"
    if score >= 75:
        return "Bon"
    if score >= 50:
        return "À améliorer"
    return "Critique"
