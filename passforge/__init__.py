"""passforge — secure password generation and an encrypted credential vault.

Author: ballesteross
License: MIT
"""

__version__ = "0.1.0"
__author__ = "ballesteross"

from .generator import (
    PasswordPolicy,
    entropy_bits,
    generate_passphrase,
    generate_password,
    strength_label,
)
from .vault import Entry, Vault, VaultError

__all__ = [
    "__version__",
    "PasswordPolicy",
    "generate_password",
    "generate_passphrase",
    "entropy_bits",
    "strength_label",
    "Vault",
    "Entry",
    "VaultError",
]
