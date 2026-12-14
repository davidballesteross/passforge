import pytest

from passforge.vault import Entry, Vault, VaultError, WrongPassword, EntryNotFound


@pytest.fixture
def vault_path(tmp_path):
    return tmp_path / "vault.json"


def test_create_and_reopen(vault_path):
    Vault.create(vault_path, "master-secret")
    v = Vault.open(vault_path, "master-secret")
    assert len(v) == 0


def test_wrong_password_rejected(vault_path):
    Vault.create(vault_path, "correct-horse")
    with pytest.raises(WrongPassword):
        Vault.open(vault_path, "wrong-password")


def test_add_get_roundtrip(vault_path):
    v = Vault.create(vault_path, "pw")
    v.add(Entry(name="github", password="s3cr3t", username="ballesteross"))

    reopened = Vault.open(vault_path, "pw")
    entry = reopened.get("github")
    assert entry.password == "s3cr3t"
    assert entry.username == "ballesteross"


def test_duplicate_requires_overwrite(vault_path):
    v = Vault.create(vault_path, "pw")
    v.add(Entry(name="x", password="a"))
    with pytest.raises(VaultError):
        v.add(Entry(name="x", password="b"))
    v.add(Entry(name="x", password="b"), overwrite=True)
    assert v.get("x").password == "b"


def test_remove(vault_path):
    v = Vault.create(vault_path, "pw")
    v.add(Entry(name="x", password="a"))
    v.remove("x")
    assert "x" not in v
    with pytest.raises(EntryNotFound):
        v.remove("x")


def test_names_sorted(vault_path):
    v = Vault.create(vault_path, "pw")
    for name in ["zebra", "alpha", "mango"]:
        v.add(Entry(name=name, password="p"))
    assert v.names() == ["alpha", "mango", "zebra"]


def test_masked_hides_password(vault_path):
    e = Entry(name="x", password="supersecret")
    assert "supersecret" not in str(e.masked())


def test_change_master(vault_path):
    v = Vault.create(vault_path, "old")
    v.add(Entry(name="x", password="a"))
    v.change_master("new")

    with pytest.raises(WrongPassword):
        Vault.open(vault_path, "old")
    reopened = Vault.open(vault_path, "new")
    assert reopened.get("x").password == "a"


def test_cannot_create_over_existing(vault_path):
    Vault.create(vault_path, "pw")
    with pytest.raises(VaultError):
        Vault.create(vault_path, "pw")
