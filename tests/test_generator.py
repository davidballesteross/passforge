import re

import pytest

from passforge.generator import (
    PasswordPolicy,
    entropy_bits,
    generate_passphrase,
    generate_password,
    strength_label,
)


def test_default_length():
    assert len(generate_password()) == 20


def test_custom_length():
    pw = generate_password(PasswordPolicy(length=40))
    assert len(pw) == 40


def test_all_classes_present():
    pw = generate_password(PasswordPolicy(length=24))
    assert any(c.islower() for c in pw)
    assert any(c.isupper() for c in pw)
    assert any(c.isdigit() for c in pw)
    assert any(not c.isalnum() for c in pw)


def test_digits_only():
    pw = generate_password(
        PasswordPolicy(length=12, lower=False, upper=False, symbols=False)
    )
    assert re.fullmatch(r"\d{12}", pw)


def test_no_ambiguous_excludes_lookalikes():
    pw = generate_password(PasswordPolicy(length=200, avoid_ambiguous=True))
    for ch in "Il1O0o":
        assert ch not in pw


def test_no_class_enabled_raises():
    with pytest.raises(ValueError):
        generate_password(
            PasswordPolicy(lower=False, upper=False, digits=False, symbols=False)
        )


def test_length_too_short_for_classes():
    with pytest.raises(ValueError):
        generate_password(PasswordPolicy(length=2))  # 4 classes required


def test_randomness_is_not_constant():
    assert generate_password() != generate_password()


def test_passphrase_word_count():
    phrase = generate_passphrase(words=6)
    assert len(phrase.split("-")) == 6


def test_passphrase_capitalize():
    phrase = generate_passphrase(words=3, capitalize=True)
    assert all(w[0].isupper() for w in phrase.split("-"))


def test_entropy_increases_with_length():
    short = entropy_bits("a" * 8, alphabet_size=26)
    long = entropy_bits("a" * 16, alphabet_size=26)
    assert long > short


def test_strength_label_buckets():
    assert strength_label(10) == "very weak"
    assert strength_label(130) == "very strong"
