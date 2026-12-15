"""Command-line interface for passforge."""

from __future__ import annotations

import argparse
import getpass
import os
import sys
from pathlib import Path

from . import __version__
from .generator import (
    PasswordPolicy,
    entropy_bits,
    generate_passphrase,
    generate_password,
    passphrase_entropy_bits,
    strength_label,
)
from .vault import Entry, Vault, VaultError, WrongPassword

DEFAULT_VAULT = Path(os.environ.get("PASSFORGE_VAULT", Path.home() / ".passforge" / "vault.json"))


def _read_master(confirm: bool = False) -> str:
    """Read the master password from the environment or an interactive prompt."""
    env = os.environ.get("PASSFORGE_MASTER")
    if env:
        return env
    master = getpass.getpass("Master password: ")
    if confirm:
        again = getpass.getpass("Confirm master password: ")
        if master != again:
            raise SystemExit("passforge: passwords did not match")
    return master


def _policy_from_args(args: argparse.Namespace) -> PasswordPolicy:
    return PasswordPolicy(
        length=args.length,
        lower=not args.no_lower,
        upper=not args.no_upper,
        digits=not args.no_digits,
        symbols=not args.no_symbols,
        avoid_ambiguous=args.no_ambiguous,
    )


# --------------------------------------------------------------------------
# command handlers
# --------------------------------------------------------------------------

def cmd_gen(args: argparse.Namespace) -> int:
    for _ in range(args.count):
        if args.passphrase:
            secret = generate_passphrase(
                words=args.words, separator=args.separator, capitalize=args.capitalize
            )
            bits = passphrase_entropy_bits(args.words)
        else:
            secret = generate_password(_policy_from_args(args))
            bits = entropy_bits(secret)
        if args.show_strength:
            print(f"{secret}\t[{bits:.0f} bits · {strength_label(bits)}]")
        else:
            print(secret)
    return 0


def cmd_init(args: argparse.Namespace) -> int:
    master = _read_master(confirm=True)
    Vault.create(args.vault, master)
    print(f"Created empty vault at {args.vault}")
    return 0


def _open(args: argparse.Namespace) -> Vault:
    master = _read_master()
    return Vault.open(args.vault, master)


def cmd_add(args: argparse.Namespace) -> int:
    vault = _open(args)
    if args.generate:
        password = generate_password(_policy_from_args(args))
    elif args.password is not None:
        password = args.password
    else:
        password = getpass.getpass(f"Password for '{args.name}': ")

    entry = Entry(
        name=args.name,
        password=password,
        username=args.username or "",
        url=args.url or "",
        notes=args.notes or "",
    )
    vault.add(entry, overwrite=args.overwrite)
    if args.generate and args.show:
        print(password)
    print(f"Saved '{args.name}'.")
    return 0


def cmd_get(args: argparse.Namespace) -> int:
    vault = _open(args)
    entry = vault.get(args.name)
    if args.show:
        print(entry.password)
        return 0
    for key, value in entry.masked().items():
        print(f"{key:>9}: {value}")
    print("\n(use --show to reveal the password)")
    return 0


def cmd_ls(args: argparse.Namespace) -> int:
    vault = _open(args)
    names = vault.names()
    if not names:
        print("(vault is empty)")
        return 0
    for name in names:
        entry = vault.get(name)
        suffix = f"  ({entry.username})" if entry.username else ""
        print(f"• {name}{suffix}")
    print(f"\n{len(names)} entr{'y' if len(names) == 1 else 'ies'}.")
    return 0


def cmd_rm(args: argparse.Namespace) -> int:
    vault = _open(args)
    vault.remove(args.name)
    print(f"Removed '{args.name}'.")
    return 0


def cmd_passwd(args: argparse.Namespace) -> int:
    vault = _open(args)
    new = getpass.getpass("New master password: ")
    again = getpass.getpass("Confirm new master password: ")
    if new != again:
        raise SystemExit("passforge: passwords did not match")
    vault.change_master(new)
    print("Master password changed.")
    return 0


# --------------------------------------------------------------------------
# parser
# --------------------------------------------------------------------------

def _add_policy_flags(p: argparse.ArgumentParser) -> None:
    p.add_argument("-l", "--length", type=int, default=20, help="password length (default 20)")
    p.add_argument("--no-lower", action="store_true", help="exclude lowercase letters")
    p.add_argument("--no-upper", action="store_true", help="exclude uppercase letters")
    p.add_argument("--no-digits", action="store_true", help="exclude digits")
    p.add_argument("--no-symbols", action="store_true", help="exclude symbols")
    p.add_argument("--no-ambiguous", action="store_true", help="exclude lookalike characters")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="passforge",
        description="Generate strong passwords and manage them in an encrypted vault.",
    )
    parser.add_argument("--version", action="version", version=f"passforge {__version__}")
    parser.add_argument(
        "--vault",
        type=Path,
        default=DEFAULT_VAULT,
        help=f"path to the vault file (default: {DEFAULT_VAULT})",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    g = sub.add_parser("gen", help="generate a password or passphrase")
    _add_policy_flags(g)
    g.add_argument("-n", "--count", type=int, default=1, help="how many to generate")
    g.add_argument("--passphrase", action="store_true", help="generate a word passphrase")
    g.add_argument("--words", type=int, default=5, help="words in a passphrase")
    g.add_argument("--separator", default="-", help="passphrase word separator")
    g.add_argument("--capitalize", action="store_true", help="capitalize passphrase words")
    g.add_argument("--show-strength", action="store_true", help="print estimated entropy")
    g.set_defaults(func=cmd_gen)

    i = sub.add_parser("init", help="create a new empty vault")
    i.set_defaults(func=cmd_init)

    a = sub.add_parser("add", help="add or update an entry")
    a.add_argument("name")
    a.add_argument("-u", "--username", help="account username")
    a.add_argument("--url", help="associated URL")
    a.add_argument("--notes", help="free-form notes")
    a.add_argument("-p", "--password", help="password (omit to be prompted)")
    a.add_argument("-g", "--generate", action="store_true", help="generate the password")
    a.add_argument("--show", action="store_true", help="print the generated password")
    a.add_argument("--overwrite", action="store_true", help="replace an existing entry")
    _add_policy_flags(a)
    a.set_defaults(func=cmd_add)

    gt = sub.add_parser("get", help="show one entry")
    gt.add_argument("name")
    gt.add_argument("--show", action="store_true", help="reveal the password")
    gt.set_defaults(func=cmd_get)

    ls = sub.add_parser("ls", help="list entry names")
    ls.set_defaults(func=cmd_ls)

    rm = sub.add_parser("rm", help="delete an entry")
    rm.add_argument("name")
    rm.set_defaults(func=cmd_rm)

    pw = sub.add_parser("passwd", help="change the master password")
    pw.set_defaults(func=cmd_passwd)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except WrongPassword as exc:
        print(f"passforge: {exc}", file=sys.stderr)
        return 3
    except VaultError as exc:
        print(f"passforge: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print()
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
