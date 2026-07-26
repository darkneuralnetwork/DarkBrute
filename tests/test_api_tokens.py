import warnings

import pytest

from darkbrute.api_tokens import TokenStore, load_token_store


def test_lookup_returns_role():
    store = TokenStore([
        {"token": "tok-view", "role": "viewer"},
        {"token": "tok-app", "role": "approver"},
    ])
    assert store.lookup("tok-view") == "viewer"
    assert store.lookup("tok-app") == "approver"


def test_lookup_unknown_returns_none():
    store = TokenStore([{"token": "tok", "role": "viewer"}])
    assert store.lookup("nope") is None
    assert store.lookup("") is None


def test_empty_store():
    store = TokenStore()
    assert store.empty
    assert store.lookup("anything") is None
    assert store.roles() == []


def test_roles_deduped():
    store = TokenStore([
        {"token": "a", "role": "viewer"},
        {"token": "b", "role": "viewer"},
        {"token": "c", "role": "approver"},
    ])
    assert store.roles() == ["approver", "viewer"]
    assert len(store) == 3


def test_role_case_insensitive():
    store = TokenStore([{"token": "t", "role": "VIEWER"}])
    assert store.lookup("t") == "viewer"


def test_load_from_yaml(tmp_path):
    f = tmp_path / "tokens.yaml"
    f.write_text(
        "tokens:\n  - token: abc123\n    role: viewer\n  - token: xyz789\n    role: approver\n",
        encoding="utf-8",
    )
    import os
    os.chmod(f, 0o600)
    store = load_token_store(f)
    assert not store.empty
    assert store.lookup("abc123") == "viewer"
    assert store.lookup("xyz789") == "approver"


def test_load_none_returns_empty():
    store = load_token_store(None)
    assert store.empty


def test_load_warns_on_loose_permissions(tmp_path):
    f = tmp_path / "tokens.yaml"
    f.write_text("tokens:\n  - token: t\n    role: viewer\n", encoding="utf-8")
    import os
    os.chmod(f, 0o644)
    with warnings.catch_warnings(record=True) as w:
        warnings.simplefilter("always")
        load_token_store(f)
        assert any("group/others" in str(x.message) for x in w)


def test_load_missing_file_raises(tmp_path):
    with pytest.raises(FileNotFoundError):
        load_token_store(tmp_path / "nope.yaml")
