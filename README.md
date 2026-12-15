<div align="center">

# 🔐 passforge

**Secure password generation and an encrypted credential vault — on the command line.**

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![CI](https://img.shields.io/github/actions/workflow/status/davidballesteross/passforge/ci.yml?branch=main)](../../actions)
[![Crypto](https://img.shields.io/badge/crypto-Fernet%20%2B%20scrypt-informational)](https://cryptography.io/)

</div>

---

## Overview

`passforge` does two things well:

1. **Generates** strong passwords and passphrases using Python's
   cryptographically secure `secrets` module.
2. **Stores** your credentials in a single encrypted vault file that only your
   master password can open.

The vault is encrypted with **Fernet** (AES-128-CBC + HMAC-SHA256). The
encryption key is derived from your master password with **scrypt**
(`N=2¹⁵, r=8, p=1`). Your master password is never written to disk — an
incorrect password simply fails to decrypt.

> ⚠️ **This is a learning / portfolio project.** It is designed to be correct
> and readable, but for protecting real high-value secrets prefer an audited
> manager. Never commit your `vault.json` to source control.

## Features

- 🎲 Secure password generator with per-class controls (length, upper, lower, digits, symbols)
- 🚫 Optional exclusion of ambiguous look-alike characters (`Il1O0o…`)
- 🗣️ Diceware-style passphrase generator using the [EFF large word list](https://www.eff.org/dice) (~12.9 bits per word, 5 words ≈ 65 bits)
- 📊 Entropy estimation and a plain-language strength label
- 🔒 Encrypted, atomic, file-backed vault (`add`, `get`, `ls`, `rm`)
- 🔑 Change-master-password support (re-keys the whole vault)
- ✅ Fully unit-tested, zero telemetry, single dependency (`cryptography`)

## Installation

```bash
git clone https://github.com/davidballesteross/passforge
cd passforge
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e .
```

That puts a `passforge` command on your PATH. You can also run it without
installing via `python -m passforge`.

## Quick start

```bash
# Generate a 24-character password and show its strength
passforge gen -l 24 --show-strength

# Generate a 5-word passphrase
passforge gen --passphrase --words 5

# Create your vault (prompts for a master password)
passforge init

# Add an entry with a freshly generated password
passforge add github -u ballesteross --url https://github.com --generate --show

# List what's stored
passforge ls

# Reveal one entry's password
passforge get github --show

# Remove an entry
passforge rm github
```

## Command reference

| Command | What it does |
|---------|--------------|
| `gen`    | Generate passwords/passphrases (does **not** touch the vault) |
| `init`   | Create a new empty encrypted vault |
| `add`    | Add or update an entry (`--overwrite` to replace) |
| `get`    | Show an entry (`--show` reveals the password) |
| `ls`     | List stored entry names |
| `rm`     | Delete an entry |
| `passwd` | Change the master password (re-encrypts the vault) |

Generator flags (`gen` and `add --generate`): `-l/--length`, `--no-lower`,
`--no-upper`, `--no-digits`, `--no-symbols`, `--no-ambiguous`.

### Configuration

| Environment variable | Purpose |
|----------------------|---------|
| `PASSFORGE_VAULT`  | Path to the vault file (default `~/.passforge/vault.json`) |
| `PASSFORGE_MASTER` | Master password, for non-interactive use (CI/scripts) |

The vault path can also be set per-invocation with `--vault /path/to/vault.json`.

## How the encryption works

```
master password ──scrypt(N=2¹⁵,r=8,p=1, salt)──▶ 32-byte key ──base64──▶ Fernet key
                                                                              │
entries (JSON) ──────────────────────────────────── Fernet.encrypt ─────────▶ token
```

The on-disk file stores only the `version`, the random `salt`, and the
encrypted `token`. Decryption fails loudly on the wrong password because
Fernet verifies its HMAC before returning any plaintext.

## Development

```bash
pip install -e ".[dev]"
pytest -q
```

## License

Released under the [MIT License](LICENSE). © ballesteross.

### Credits

The passphrase word list ([`passforge/data/eff_large_wordlist.txt`](passforge/data/eff_large_wordlist.txt))
is the [EFF Large Wordlist](https://www.eff.org/dice) by the Electronic Frontier
Foundation, used under [CC BY 3.0 US](https://creativecommons.org/licenses/by/3.0/us/).
The four hyphenated words are skipped when it is loaded.
