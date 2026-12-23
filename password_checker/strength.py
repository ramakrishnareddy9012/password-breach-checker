"""Practical password strength rules.

The score comes from length and real unpredictability, not from the old
"one uppercase, one digit, one symbol" checklist. A password like
"Summer2024!" passes that checklist and is still guessed in minutes.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from pathlib import Path

DATA_FILE = Path(__file__).resolve().parent.parent / "data" / "common-passwords.txt"

# Long runs that people type without thinking.
SEQUENCES = (
    "abcdefghijklmnopqrstuvwxyz",
    "01234567890",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
)

OBVIOUS_WORDS = (
    "password", "passwd", "admin", "welcome", "letmein", "qwerty",
    "iloveyou", "dragon", "monkey", "football", "cricket", "india",
    "summer", "winter", "spring", "autumn", "monsoon",
)

LABELS = ("Very weak", "Weak", "Fair", "Strong", "Very strong")


def load_common_passwords(path: Path = DATA_FILE) -> frozenset[str]:
    """Load the bundled list of the most common passwords (lowercase)."""
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return frozenset()
    return frozenset(
        line.strip().lower()
        for line in text.splitlines()
        if line.strip() and not line.startswith("#")
    )


def character_pool(password: str) -> int:
    """Rough size of the alphabet an attacker has to search."""
    pool = 0
    if re.search(r"[a-z]", password):
        pool += 26
    if re.search(r"[A-Z]", password):
        pool += 26
    if re.search(r"[0-9]", password):
        pool += 10
    if re.search(r"[^A-Za-z0-9]", password):
        pool += 33
    return pool


def estimate_entropy(password: str) -> float:
    """Upper bound on entropy in bits (length x log2(pool)).

    This is an upper bound: a human-chosen password carries less real
    entropy than its length suggests, which is why the rules below exist.
    """
    pool = character_pool(password)
    if pool == 0 or not password:
        return 0.0
    return len(password) * math.log2(pool)


def has_sequence(password: str, run: int = 4) -> str | None:
    """Return the first run of 4+ sequential characters, if any."""
    lowered = password.lower()
    for seq in SEQUENCES:
        for i in range(len(seq) - run + 1):
            chunk = seq[i:i + run]
            if chunk in lowered or chunk[::-1] in lowered:
                return chunk
    return None


def is_repetitive(password: str) -> bool:
    """True when the password is mostly the same few characters."""
    if len(password) < 6:
        return False
    return len(set(password)) / len(password) < 0.4


@dataclass
class StrengthReport:
    length: int
    entropy_bits: float
    score: int
    label: str
    problems: list[str] = field(default_factory=list)
    suggestions: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "length": self.length,
            "entropy_bits": round(self.entropy_bits, 1),
            "score": self.score,
            "label": self.label,
            "problems": self.problems,
            "suggestions": self.suggestions,
        }


def evaluate(password: str, common: frozenset[str] | None = None) -> StrengthReport:
    """Score a password from 0 (very weak) to 4 (very strong)."""
    common = load_common_passwords() if common is None else common
    length = len(password)
    entropy = estimate_entropy(password)
    problems: list[str] = []
    suggestions: list[str] = []
    penalty = 0

    if length < 8:
        problems.append("Shorter than 8 characters.")
        suggestions.append("Use at least 12 characters.")
        penalty += 2
    elif length < 12:
        suggestions.append("Length is the cheapest strength: 16+ characters is better.")

    if password.lower() in common:
        problems.append("Appears in the list of most common passwords.")
        suggestions.append("Pick something no one else would pick.")
        penalty += 2

    seq = has_sequence(password)
    if seq:
        problems.append(f"Contains the predictable run '{seq}'.")
        penalty += 1

    if is_repetitive(password):
        problems.append("Repeats the same few characters.")
        penalty += 1

    for word in OBVIOUS_WORDS:
        if word in password.lower():
            problems.append(f"Contains the common word '{word}'.")
            suggestions.append("Avoid words, names, teams and seasons.")
            penalty += 1
            break

    if re.fullmatch(r"[0-9]+", password or "x"):
        problems.append("Digits only.")
        penalty += 1
    if re.search(r"(19|20)\d{2}", password):
        problems.append("Contains a year, which attackers try first.")
        penalty += 1

    score = 0
    if length >= 8:
        score = 1
    if length >= 12:
        score = 2
    if length >= 16 and entropy >= 60:
        score = 3
    if length >= 20 and entropy >= 80:
        score = 4

    score = max(0, min(4, score - penalty))
    if length < 8:
        score = min(score, 1)
    if password.lower() in common:
        score = min(score, 1)

    if not suggestions:
        suggestions.append("Good as is. Store it in a password manager and never reuse it.")

    return StrengthReport(
        length=length,
        entropy_bits=entropy,
        score=score,
        label=LABELS[score],
        problems=problems,
        suggestions=suggestions,
    )
