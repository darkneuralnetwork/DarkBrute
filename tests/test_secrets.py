"""Tests for secrets-vault integration (darkbrute.secrets)."""
from __future__ import annotations

import os
import warnings
from pathlib import Path

import pytest

from darkbrute.secrets import (
    CompositeSecretProvider,
    EnvSecretProvider,
    FileSecretProvider,
    SecretError,
    SecretsConfig,
    VaultSecretProvider,
    build_secret_provider,
    is_reference,
    resolve_secret,
)


# ---------------------------------------------------------------------------
# is_reference
# ---------------------------------------------------------------------------

def test_is_reference_env():
    assert is_reference("env:MY_VAR")


def test_is_reference_vault():
    assert is_reference("vault:secret/path#field")


def test_is_reference_file():
    assert is_reference("file:/etc/secret")


def test_is_reference_plaintext_false():
    assert not is_reference("plain-password")
    assert not is_reference("")
    assert not is_reference("admin")


def test_is_reference_non_string():
    assert not is_reference(123)
    assert not is_reference(None)


# ---------------------------------------------------------------------------
# resolve_secret — plaintext passthrough
# ---------------------------------------------------------------------------

def test_resolve_plaintext_no_provider():
    assert resolve_secret("plain") == "plain"


def test_resolve_plaintext_with_provider():
    provider = CompositeSecretProvider([EnvSecretProvider()])
    assert resolve_secret("plain", provider) == "plain"


def test_resolve_reference_no_provider_raises():
    with pytest.raises(SecretError, match="no secret provider"):
        resolve_secret("env:MY_VAR", None)


# ---------------------------------------------------------------------------
# EnvSecretProvider
# ---------------------------------------------------------------------------

def test_env_provider_resolves(monkeypatch):
    monkeypatch.setenv("DarkBrute_TEST_VAR", "secret-value")
    p = EnvSecretProvider()
    assert p.can_resolve("env:DarkBrute_TEST_VAR")
    assert p.resolve("env:DarkBrute_TEST_VAR") == "secret-value"


def test_env_provider_unset_var(monkeypatch):
    monkeypatch.delenv("DarkBrute_TEST_MISSING", raising=False)
    p = EnvSecretProvider()
    with pytest.raises(SecretError, match="not set"):
        p.resolve("env:DarkBrute_TEST_MISSING")


def test_env_provider_empty_var(monkeypatch):
    monkeypatch.setenv("DarkBrute_TEST_EMPTY", "")
    p = EnvSecretProvider()
    with pytest.raises(SecretError, match="empty"):
        p.resolve("env:DarkBrute_TEST_EMPTY")


def test_env_provider_missing_name():
    p = EnvSecretProvider()
    with pytest.raises(SecretError, match="missing variable name"):
        p.resolve("env:")


def test_env_provider_cannot_resolve_vault():
    p = EnvSecretProvider()
    assert not p.can_resolve("vault:path#field")


# ---------------------------------------------------------------------------
# FileSecretProvider
# ---------------------------------------------------------------------------

def test_file_provider_resolves(tmp_path):
    f = tmp_path / "secret"
    f.write_text("file-secret-value\n", encoding="utf-8")
    os.chmod(f, 0o600)
    p = FileSecretProvider()
    ref = f"file:{f}"
    assert p.can_resolve(ref)
    assert p.resolve(ref) == "file-secret-value"  # trimmed


def test_file_provider_not_found(tmp_path):
    p = FileSecretProvider()
    with pytest.raises(SecretError, match="not found"):
        p.resolve(f"file:{tmp_path / 'nope'}")


def test_file_provider_empty_file(tmp_path):
    f = tmp_path / "empty"
    f.write_text("   \n", encoding="utf-8")
    os.chmod(f, 0o600)
    p = FileSecretProvider()
    with pytest.raises(SecretError, match="empty"):
        p.resolve(f"file:{f}")


def test_file_provider_warns_on_loose_perms(tmp_path):
    f = tmp_path / "loose"
    f.write_text("val", encoding="utf-8")
    os.chmod(f, 0o644)
    p = FileSecretProvider()
    with warnings.catch_warnings(record=True) as w:
        warnings.simplefilter("always")
        val = p.resolve(f"file:{f}")
    assert val == "val"
    assert any("group/others" in str(x.message) for x in w)


def test_file_provider_missing_path():
    p = FileSecretProvider()
    with pytest.raises(SecretError, match="missing path"):
        p.resolve("file:")


# ---------------------------------------------------------------------------
# VaultSecretProvider (mocked client via client_factory)
# ---------------------------------------------------------------------------

class _FakeVaultV2:
    def __init__(self, responses, mount):
        self.responses = responses
        self.mount = mount

    def read_secret_version(self, path, mount_point):
        assert mount_point == self.mount
        return self.responses.get(path, {}).get("resp")


class _FakeVaultClient:
    def __init__(self, responses, mount="secret", authenticated=True):
        v2 = _FakeVaultV2(responses, mount)
        self.secrets = type("S", (), {"kv": type("KV", (), {"v2": v2})()})()
        self._authenticated = authenticated
        self.token = None

    def is_authenticated(self):
        return self._authenticated


def _vault_provider(responses, **kw):
    client = _FakeVaultClient(responses, mount=kw.pop("mount", "secret"))
    return VaultSecretProvider(
        address="https://vault.example:8200",
        mount="secret",
        client_factory=lambda: client,
        **kw,
    ), client


def test_vault_provider_resolves():
    responses = {
        "cisco/mk1": {"resp": {"data": {"data": {"admin_pw": "vault-secret"}}}},
    }
    p, _ = _vault_provider(responses)
    assert p.can_resolve("vault:cisco/mk1#admin_pw")
    assert p.resolve("vault:cisco/mk1#admin_pw") == "vault-secret"


def test_vault_provider_missing_field():
    responses = {
        "cisco/mk1": {"resp": {"data": {"data": {"other": "x"}}}},
    }
    p, _ = _vault_provider(responses)
    with pytest.raises(SecretError, match="no field"):
        p.resolve("vault:cisco/mk1#admin_pw")


def test_vault_provider_missing_hash():
    p, _ = _vault_provider({})
    with pytest.raises(SecretError, match="missing '#field'"):
        p.resolve("vault:cisco/mk1")


def test_vault_provider_empty_path_or_field():
    p, _ = _vault_provider({})
    with pytest.raises(SecretError, match="missing path or field"):
        p.resolve("vault:#field")
    with pytest.raises(SecretError, match="missing path or field"):
        p.resolve("vault:path#")


def test_vault_provider_read_failure():
    class _FailingV2:
        def read_secret_version(self, path, mount_point):
            raise RuntimeError("connection refused")

    class _FailingClient:
        def __init__(self):
            self.secrets = type("S", (), {"kv": type("KV", (), {"v2": _FailingV2()})()})()
            self.token = None

        def is_authenticated(self):
            return True

    p = VaultSecretProvider(address="https://vault.example:8200",
                            client_factory=lambda: _FailingClient())
    with pytest.raises(SecretError, match="vault read failed"):
        p.resolve("vault:path#field")


def test_vault_provider_requires_address():
    with pytest.raises(SecretError, match="requires an address"):
        VaultSecretProvider(address="")


def test_vault_provider_nonstring_value_coerced():
    responses = {
        "p": {"resp": {"data": {"data": {"n": 42}}}},
    }
    p, _ = _vault_provider(responses)
    assert p.resolve("vault:p#n") == "42"


def test_vault_provider_cannot_resolve_env():
    p, _ = _vault_provider({})
    assert not p.can_resolve("env:VAR")


# ---------------------------------------------------------------------------
# CompositeSecretProvider
# ---------------------------------------------------------------------------

def test_composite_dispatches_by_prefix(monkeypatch):
    monkeypatch.setenv("DarkBrute_X", "env-val")
    c = CompositeSecretProvider([EnvSecretProvider(), FileSecretProvider()])
    assert c.resolve("env:DarkBrute_X") == "env-val"


def test_composite_no_provider_raises():
    c = CompositeSecretProvider([])
    with pytest.raises(SecretError, match="no secret provider"):
        c.resolve("env:VAR")


def test_composite_names():
    c = CompositeSecretProvider([EnvSecretProvider(), FileSecretProvider()])
    assert c.names == ["env", "file"]
    assert len(c) == 2


# ---------------------------------------------------------------------------
# build_secret_provider / SecretsConfig
# ---------------------------------------------------------------------------

def test_build_provider_none_mode():
    p = build_secret_provider(SecretsConfig(default_provider="none"))
    assert len(p) == 0


def test_build_provider_auto_includes_env_file(monkeypatch):
    p = build_secret_provider(SecretsConfig(default_provider="auto"))
    assert "env" in p.names
    assert "file" in p.names
    assert "vault" not in p.names


def test_build_provider_auto_includes_vault_when_configured():
    p = build_secret_provider(SecretsConfig(
        default_provider="auto", vault_address="https://v:8200",
    ))
    assert "vault" in p.names


def test_build_provider_env_only():
    p = build_secret_provider(SecretsConfig(default_provider="env"))
    assert p.names == ["env"]


def test_build_provider_vault_only_requires_address():
    with pytest.raises(SecretError, match="not configured"):
        build_secret_provider(SecretsConfig(default_provider="vault"))


def test_build_provider_vault_only_with_address():
    p = build_secret_provider(SecretsConfig(
        default_provider="vault", vault_address="https://v:8200",
    ))
    assert p.names == ["vault"]


def test_build_provider_none_cfg():
    assert len(build_secret_provider(None)) == 0


# ---------------------------------------------------------------------------
# Integration: loaders resolve references
# ---------------------------------------------------------------------------

def test_load_management_credentials_resolves_env(monkeypatch, tmp_path):
    monkeypatch.setenv("DarkBrute_MGMT_PW", "resolved-mgmt-pw")
    from darkbrute.management import load_management_credentials
    f = tmp_path / "mgmt.yaml"
    f.write_text(
        "credentials:\n"
        "  - asset_id: mk1\n"
        "    username: admin\n"
        "    password: env:DarkBrute_MGMT_PW\n",
        encoding="utf-8",
    )
    os.chmod(f, 0o600)
    provider = CompositeSecretProvider([EnvSecretProvider()])
    store = load_management_credentials(f, secret_provider=provider)
    cred = store.lookup("mk1", "10.0.0.1")
    assert cred is not None
    assert cred.password == "resolved-mgmt-pw"
    assert cred.username == "admin"


def test_load_management_credentials_plaintext_without_provider(tmp_path):
    from darkbrute.management import load_management_credentials
    f = tmp_path / "mgmt.yaml"
    f.write_text(
        "credentials:\n  - asset_id: mk1\n    username: admin\n    password: plain\n",
        encoding="utf-8",
    )
    os.chmod(f, 0o600)
    store = load_management_credentials(f)  # no provider
    cred = store.lookup("mk1", "1.2.3.4")
    assert cred.password == "plain"


def test_load_management_credentials_reference_without_provider_raises(tmp_path):
    from darkbrute.management import load_management_credentials
    f = tmp_path / "mgmt.yaml"
    f.write_text(
        "credentials:\n  - asset_id: mk1\n    username: admin\n    password: env:MISSING\n",
        encoding="utf-8",
    )
    os.chmod(f, 0o600)
    with pytest.raises(SecretError, match="no secret provider"):
        load_management_credentials(f)


def test_load_credential_list_resolves_env(monkeypatch, tmp_path):
    monkeypatch.setenv("DarkBrute_VAL_PW", "resolved-val-pw")
    from darkbrute.validators import load_credential_list
    f = tmp_path / "creds.txt"
    # admin:env:DarkBrute_VAL_PW — split on first colon → password = "env:DarkBrute_VAL_PW"
    f.write_text("admin:env:DarkBrute_VAL_PW\nadmin:plain\n", encoding="utf-8")
    provider = CompositeSecretProvider([EnvSecretProvider()])
    creds = load_credential_list(f, secret_provider=provider)
    assert len(creds) == 2
    assert creds[0].username == "admin"
    assert creds[0].password == "resolved-val-pw"
    assert creds[1].password == "plain"


def test_load_credential_list_plaintext_without_provider(tmp_path):
    from darkbrute.validators import load_credential_list
    f = tmp_path / "creds.txt"
    f.write_text("admin:admin\n", encoding="utf-8")
    creds = load_credential_list(f)
    assert creds[0].password == "admin"


def test_load_credential_list_reference_without_provider_raises(tmp_path):
    from darkbrute.validators import load_credential_list
    f = tmp_path / "creds.txt"
    f.write_text("admin:env:MISSING\n", encoding="utf-8")
    with pytest.raises(SecretError, match="no secret provider"):
        load_credential_list(f)


def test_load_credential_list_file_reference(tmp_path):
    from darkbrute.validators import load_credential_list
    secret_file = tmp_path / "pw"
    secret_file.write_text("file-pw\n", encoding="utf-8")
    os.chmod(secret_file, 0o600)
    f = tmp_path / "creds.txt"
    f.write_text(f"admin:file:{secret_file}\n", encoding="utf-8")
    provider = CompositeSecretProvider([FileSecretProvider()])
    creds = load_credential_list(f, secret_provider=provider)
    assert creds[0].password == "file-pw"
