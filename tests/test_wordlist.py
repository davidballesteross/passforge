import math
import re

from passforge.generator import (
    WORDLIST,
    generate_passphrase,
    passphrase_entropy_bits,
    strength_label,
)


def test_wordlist_is_the_eff_large_list_without_hyphenated_words():
    assert len(WORDLIST) == 7776 - 4
    assert len(set(WORDLIST)) == len(WORDLIST)  # no word is more likely than another
    assert WORDLIST[0] == "abacus" and WORDLIST[-1] == "zoom"


def test_words_are_plain_lowercase():
    assert all(re.fullmatch(r"[a-z]{3,9}", w) for w in WORDLIST)


def test_hyphenated_words_are_skipped():
    for word in ("drop-down", "felt-tip", "t-shirt", "yo-yo", "dropdown", "tshirt"):
        assert word not in WORDLIST
    assert "yoyo" in WORDLIST  # listed separately by the EFF


def test_passphrase_words_come_from_the_list():
    phrase = generate_passphrase(words=8)
    parts = phrase.split("-")
    assert len(parts) == 8
    assert all(p in WORDLIST for p in parts)


def test_default_passphrase_is_strong():
    bits = passphrase_entropy_bits(5)
    assert math.isclose(bits, 5 * math.log2(7772))
    assert round(bits) == 65
    assert strength_label(bits) == "strong"
