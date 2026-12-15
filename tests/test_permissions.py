import os
import stat

import pytest

from passforge.vault import Entry, Vault

pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX file permissions")


def _mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


def test_new_vault_is_owner_only(tmp_path):
    path = tmp_path / "vault.json"
    Vault.create(path, "pw")
    assert _mode(path) == 0o600


def test_vault_directory_is_owner_only(tmp_path):
    path = tmp_path / ".passforge" / "vault.json"
    Vault.create(path, "pw")
    assert _mode(path.parent) == 0o700


def test_saving_tightens_an_existing_world_readable_vault(tmp_path):
    path = tmp_path / "vault.json"
    vault = Vault.create(path, "pw")
    os.chmod(path, 0o644)  # e.g. created by an older version

    vault.add(Entry(name="site", password="secret"))

    assert _mode(path) == 0o600


def test_stale_temp_file_does_not_leak_permissions(tmp_path):
    path = tmp_path / "vault.json"
    stale = tmp_path / "vault.json.tmp"
    stale.write_text("leftover")
    os.chmod(stale, 0o666)

    Vault.create(path, "pw")

    assert _mode(path) == 0o600
    assert not stale.exists()
