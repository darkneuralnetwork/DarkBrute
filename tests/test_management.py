import warnings

import pytest

from darkbrute.management import ManagementCredential, ManagementCredentialStore, load_management_credentials


def test_store_lookup_by_asset_id():
    store = ManagementCredentialStore([
        {"asset_id": "mk1", "username": "admin", "password": "secret1"},
        {"host": "10.0.0.3", "username": "root", "password": "secret2"},
    ])
    c = store.lookup("mk1", "10.0.0.2")
    assert c is not None and c.username == "admin" and c.password == "secret1"
    assert "asset_id=mk1" in c.matched_by


def test_store_lookup_falls_back_to_host():
    store = ManagementCredentialStore([
        {"host": "10.0.0.3", "username": "root", "password": "secret2"},
    ])
    c = store.lookup("hw1", "10.0.0.3")
    assert c is not None and c.username == "root"
    assert "host=10.0.0.3" in c.matched_by


def test_store_lookup_misses():
    store = ManagementCredentialStore([{"asset_id": "x", "username": "a", "password": "b"}])
    assert store.lookup("y", "10.0.0.9") is None


def test_store_empty():
    store = ManagementCredentialStore()
    assert store.empty
    assert store.lookup("x", "y") is None


def test_load_from_yaml(tmp_path):
    f = tmp_path / "mgmt.yaml"
    f.write_text(
        "credentials:\n"
        "  - asset_id: mk1\n"
        "    username: admin\n"
        "    password: pw1\n"
        "  - host: 10.0.0.3\n"
        "    username: admin\n"
        "    password: pw2\n",
        encoding="utf-8",
    )
    os_chmod = pytest.importorskip("os")
    os_chmod.chmod(f, 0o600)
    store = load_management_credentials(f)
    assert not store.empty
    assert store.lookup("mk1", "x").username == "admin"
    assert store.lookup("x", "10.0.0.3").password == "pw2"


def test_load_none_returns_empty():
    store = load_management_credentials(None)
    assert store.empty


def test_load_warns_on_loose_permissions(tmp_path):
    f = tmp_path / "mgmt.yaml"
    f.write_text("credentials:\n  - asset_id: x\n    username: a\n    password: b\n", encoding="utf-8")
    import os
    os.chmod(f, 0o644)
    with warnings.catch_warnings(record=True) as w:
        warnings.simplefilter("always")
        load_management_credentials(f)
        assert any("group/others" in str(x.message) for x in w)


def test_load_missing_file_raises(tmp_path):
    with pytest.raises(FileNotFoundError):
        load_management_credentials(tmp_path / "nope.yaml")
