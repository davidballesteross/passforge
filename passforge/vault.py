"""Encrypted credential vault.

The vault is a single JSON file. Secrets are encrypted with Fernet
(AES-128-CBC + HMAC-SHA256) using a key derived from the user's master
password via scrypt. The master password is never stored; an incorrect one
simply fails to decrypt.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

VAULT_VERSION = 1
# scrypt work factors — strong but still fast enough for an interactive CLI.
SCRYPT_N = 2**15
SCRYPT_R = 8
SCRYPT_P = 1
SALT_BYTES = 16
# scrypt needs ~128 * N * r bytes (~32 MiB here); OpenSSL's default cap is too
# low, so we raise it with headroom.
SCRYPT_MAXMEM = 128 * SCRYPT_N * SCRYPT_R * 2


class VaultError(Exception):
    """Base class for vault problems."""


class WrongPassword(VaultError):
    """Raised when the master password cannot decrypt the vault."""


class EntryNotFound(VaultError):
    """Raised when a requested entry name does not exist."""


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


@dataclass
class Entry:
    """A single stored credential."""

    name: str
    password: str
    username: str = ""
    url: str = ""
    notes: str = ""
    created: str = field(default_factory=_now)
    updated: str = field(default_factory=_now)

    def masked(self) -> dict:
        d = asdict(self)
        d["password"] = "••••••••"
        return d


def _derive_key(master: str, salt: bytes) -> bytes:
    """Derive a 32-byte Fernet key from the master password and salt."""
    raw = hashlib.scrypt(
        master.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        maxmem=SCRYPT_MAXMEM,
        dklen=32,
    )
    return base64.urlsafe_b64encode(raw)


class Vault:
    """An encrypted, file-backed collection of :class:`Entry` records."""

    def __init__(self, path: Path, fernet: Fernet, salt: bytes, entries: dict[str, Entry]):
        self.path = Path(path)
        self._fernet = fernet
        self._salt = salt
        self._entries = entries

    # ----- lifecycle ---------------------------------------------------

    @classmethod
    def create(cls, path: Path, master: str) -> "Vault":
        """Create a brand-new empty vault at ``path``."""
        path = Path(path)
        if path.exists():
            raise VaultError(f"vault already exists: {path}")
        salt = os.urandom(SALT_BYTES)
        fernet = Fernet(_derive_key(master, salt))
        vault = cls(path, fernet, salt, {})
        vault.save()
        return vault

    @classmethod
    def open(cls, path: Path, master: str) -> "Vault":
        """Open and decrypt an existing vault."""
        path = Path(path)
        if not path.exists():
            raise VaultError(f"no vault found at {path}")
        blob = json.loads(path.read_text(encoding="utf-8"))
        if blob.get("version") != VAULT_VERSION:
            raise VaultError(f"unsupported vault version: {blob.get('version')}")

        salt = base64.b64decode(blob["salt"])
        fernet = Fernet(_derive_key(master, salt))
        try:
            payload = fernet.decrypt(blob["token"].encode("ascii"))
        except InvalidToken as exc:  # wrong password or corrupted file
            raise WrongPassword("incorrect master password") from exc

        raw_entries = json.loads(payload.decode("utf-8"))
        entries = {name: Entry(**data) for name, data in raw_entries.items()}
        return cls(path, fernet, salt, entries)

    def save(self) -> None:
        """Encrypt and atomically write the vault to disk."""
        raw = {name: asdict(e) for name, e in self._entries.items()}
        token = self._fernet.encrypt(json.dumps(raw).encode("utf-8"))
        blob = {
            "version": VAULT_VERSION,
            "salt": base64.b64encode(self._salt).decode("ascii"),
            "token": token.decode("ascii"),
        }
        # Owner-only permissions (on POSIX): the vault is encrypted, but a
        # readable file still invites an offline attack on the master password.
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            if os.name == "posix":
                os.fchmod(fh.fileno(), 0o600)  # in case a stale .tmp existed
            fh.write(json.dumps(blob, indent=2))
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self.path)  # atomic on same filesystem; keeps 0600

    # ----- operations --------------------------------------------------

    def add(self, entry: Entry, overwrite: bool = False) -> None:
        if entry.name in self._entries and not overwrite:
            raise VaultError(f"entry '{entry.name}' already exists (use overwrite)")
        if entry.name in self._entries:
            entry.created = self._entries[entry.name].created
        entry.updated = _now()
        self._entries[entry.name] = entry
        self.save()

    def get(self, name: str) -> Entry:
        try:
            return self._entries[name]
        except KeyError as exc:
            raise EntryNotFound(name) from exc

    def remove(self, name: str) -> None:
        if name not in self._entries:
            raise EntryNotFound(name)
        del self._entries[name]
        self.save()

    def names(self) -> list[str]:
        return sorted(self._entries)

    def __len__(self) -> int:
        return len(self._entries)

    def __contains__(self, name: object) -> bool:
        return name in self._entries

    def change_master(self, new_master: str) -> None:
        """Re-key the vault with a new master password."""
        self._salt = os.urandom(SALT_BYTES)
        self._fernet = Fernet(_derive_key(new_master, self._salt))
        self.save()
