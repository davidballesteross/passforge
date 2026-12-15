import math
import re

from passforge.cli import main
from passforge.generator import WORDLIST, passphrase_entropy_bits, strength_label

BITS_PER_WORD = math.log2(len(set(WORDLIST)))


def test_passphrase_entropy_depends_on_words_not_letters():
    assert passphrase_entropy_bits(5) == 5 * BITS_PER_WORD
    assert passphrase_entropy_bits(5, wordlist_size=7776) == 5 * math.log2(7776)
    assert passphrase_entropy_bits(0) == 0.0


def _reported_bits(output: str) -> int:
    match = re.search(r"\[(\d+) bits", output)
    assert match, output
    return int(match.group(1))


def test_cli_reports_real_passphrase_strength(capsys):
    assert main(["gen", "--passphrase", "--words", "5", "--show-strength"]) == 0
    out = capsys.readouterr().out
    assert _reported_bits(out) == round(5 * BITS_PER_WORD)
    assert strength_label(5 * BITS_PER_WORD) in out


def test_capitalize_and_separator_do_not_add_strength(capsys):
    main(["gen", "--passphrase", "--words", "6", "--show-strength"])
    plain = _reported_bits(capsys.readouterr().out)
    main(["gen", "--passphrase", "--words", "6", "--capitalize", "--separator", "#!", "--show-strength"])
    fancy = _reported_bits(capsys.readouterr().out)
    assert plain == fancy


def test_cli_password_strength_unchanged(capsys):
    main(["gen", "--length", "20", "--show-strength"])
    assert _reported_bits(capsys.readouterr().out) > 100
