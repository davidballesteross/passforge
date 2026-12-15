"""Cryptographically secure password and passphrase generation.

Every random choice uses :mod:`secrets`, never :mod:`random`.
"""

from __future__ import annotations

import math
import secrets
import string
from dataclasses import dataclass
from importlib.resources import files

# Characters that are easy to confuse when read aloud or in some fonts.
AMBIGUOUS = set("Il1O0o|`'\";:,.")

LOWER = string.ascii_lowercase
UPPER = string.ascii_uppercase
DIGITS = string.digits
SYMBOLS = "!@#$%^&*()-_=+[]{}<>?/"


@dataclass(frozen=True)
class PasswordPolicy:
    """Rules describing which character classes a password must contain."""

    length: int = 20
    lower: bool = True
    upper: bool = True
    digits: bool = True
    symbols: bool = True
    avoid_ambiguous: bool = False

    def alphabet(self) -> str:
        pools = []
        if self.lower:
            pools.append(LOWER)
        if self.upper:
            pools.append(UPPER)
        if self.digits:
            pools.append(DIGITS)
        if self.symbols:
            pools.append(SYMBOLS)
        if not pools:
            raise ValueError("at least one character class must be enabled")
        alphabet = "".join(pools)
        if self.avoid_ambiguous:
            alphabet = "".join(c for c in alphabet if c not in AMBIGUOUS)
        return alphabet

    def required_pools(self) -> list[str]:
        """Return each enabled pool so we can guarantee representation."""
        pools = []
        for enabled, pool in (
            (self.lower, LOWER),
            (self.upper, UPPER),
            (self.digits, DIGITS),
            (self.symbols, SYMBOLS),
        ):
            if not enabled:
                continue
            if self.avoid_ambiguous:
                pool = "".join(c for c in pool if c not in AMBIGUOUS)
            if pool:
                pools.append(pool)
        return pools


def generate_password(policy: PasswordPolicy | None = None) -> str:
    """Generate a random password satisfying ``policy``.

    The result is guaranteed to contain at least one character from every
    enabled class, then shuffled so the guaranteed characters are not in a
    predictable position.
    """
    policy = policy or PasswordPolicy()
    pools = policy.required_pools()
    if policy.length < len(pools):
        raise ValueError(
            f"length {policy.length} is too short for {len(pools)} required classes"
        )

    alphabet = policy.alphabet()

    # One guaranteed character from each required class...
    chars = [secrets.choice(pool) for pool in pools]
    # ...then fill the rest from the full alphabet.
    chars += [secrets.choice(alphabet) for _ in range(policy.length - len(pools))]

    # Fisher–Yates shuffle using secrets for unbiased ordering.
    for i in range(len(chars) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        chars[i], chars[j] = chars[j], chars[i]

    return "".join(chars)


def generate_passphrase(words: int = 5, separator: str = "-", capitalize: bool = False) -> str:
    """Generate a diceware-style passphrase from the EFF large word list."""
    if words < 1:
        raise ValueError("a passphrase needs at least one word")
    chosen = [secrets.choice(WORDLIST) for _ in range(words)]
    if capitalize:
        chosen = [w.capitalize() for w in chosen]
    return separator.join(chosen)


def passphrase_entropy_bits(words: int, wordlist_size: int | None = None) -> float:
    """Entropy in bits of a passphrase of ``words`` words chosen at random.

    Each word is one uniform pick from the word list, so a passphrase carries
    ``words * log2(len(wordlist))`` bits no matter how many letters it has.
    Separators and capitalisation are fixed choices and add nothing.
    """
    if words < 1:
        return 0.0
    size = wordlist_size if wordlist_size is not None else len(set(WORDLIST))
    return words * math.log2(max(size, 1))


def entropy_bits(password: str, alphabet_size: int | None = None) -> float:
    """Estimate the entropy of a password in bits.

    When ``alphabet_size`` is not supplied it is inferred from the character
    classes actually present in the password. This assumes every character
    was chosen at random: do not use it for passphrases, whose strength
    depends on the word list (see :func:`passphrase_entropy_bits`).
    """
    if not password:
        return 0.0
    if alphabet_size is None:
        size = 0
        if any(c in LOWER for c in password):
            size += len(LOWER)
        if any(c in UPPER for c in password):
            size += len(UPPER)
        if any(c in DIGITS for c in password):
            size += len(DIGITS)
        if any(c in SYMBOLS for c in password):
            size += len(SYMBOLS)
        alphabet_size = max(size, 1)
    return len(password) * math.log2(alphabet_size)


def strength_label(bits: float) -> str:
    """Human-readable strength bucket for a given entropy in bits."""
    if bits < 28:
        return "very weak"
    if bits < 36:
        return "weak"
    if bits < 60:
        return "reasonable"
    if bits < 128:
        return "strong"
    return "very strong"


def _load_wordlist() -> tuple[str, ...]:
    """Load the EFF large word list shipped in ``passforge/data``.

    The file is kept exactly as the EFF publishes it (7776 words, one per
    roll of five dice). The four hyphenated words (``drop-down``,
    ``felt-tip``, ``t-shirt``, ``yo-yo``) are skipped so the default ``-``
    separator stays unambiguous; joining them instead would duplicate
    ``yoyo``. That leaves 7772 distinct words, ~12.9 bits each.
    """
    text = files("passforge").joinpath("data/eff_large_wordlist.txt").read_text(encoding="ascii")
    words = []
    for line in text.splitlines():
        _dice, word = line.split("\t")
        if "-" not in word:
            words.append(word)
    return tuple(words)


# EFF Large Wordlist, (c) Electronic Frontier Foundation, CC BY 3.0 US:
# https://www.eff.org/dice
WORDLIST: tuple[str, ...] = _load_wordlist()
