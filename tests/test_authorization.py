import pytest
from darkbrute.authorization import (
    AuthorizationError,
    asset_in_scope,
    authorize_assets,
    in_maintenance_window,
    require_credential_validation_authorization,
)
from darkbrute.config import Scope
from darkbrute.models import Asset


def _scope(allowlist):
    return Scope(name="t", owner="t", authorization="I am authorized", allowlist=allowlist)


def test_asset_in_scope_cidr():
    s = _scope(["10.0.0.0/8"])
    assert asset_in_scope(Asset(id="a", host="10.1.2.3", vendor="x", protocol="snapshot"), s)
    assert not asset_in_scope(Asset(id="b", host="192.168.1.1", vendor="x", protocol="snapshot"), s)


def test_asset_in_scope_exact_host():
    s = _scope(["mgmt-01.example.internal"])
    assert asset_in_scope(Asset(id="a", host="mgmt-01.example.internal", vendor="x", protocol="snapshot"), s)
    assert not asset_in_scope(Asset(id="b", host="mgmt-02.example.internal", vendor="x", protocol="snapshot"), s)


def test_authorize_assets_rejects_out_of_scope():
    s = _scope(["10.0.0.0/8"])
    assets = [
        Asset(id="in", host="10.0.0.1", vendor="x", protocol="snapshot"),
        Asset(id="out", host="8.8.8.8", vendor="x", protocol="snapshot"),
    ]
    auth, rej = authorize_assets(assets, s)
    assert [a.id for a in auth] == ["in"]
    assert [a.id for a in rej] == ["out"]


def test_authorize_assets_raises_if_none_authorized():
    s = _scope(["10.0.0.0/8"])
    with pytest.raises(AuthorizationError):
        authorize_assets([Asset(id="x", host="8.8.8.8", vendor="x", protocol="snapshot")], s)


def test_require_cv_authorization_all_flags():
    s = _scope(["10.0.0.0/8"])
    with pytest.raises(AuthorizationError):
        require_credential_validation_authorization(
            enable_flag=False, i_am_authorized_flag=True, scope=s,
            outside_maintenance_window=False)
    with pytest.raises(AuthorizationError):
        require_credential_validation_authorization(
            enable_flag=True, i_am_authorized_flag=False, scope=s,
            outside_maintenance_window=False)
    # All safeguards satisfied -> no raise.
    require_credential_validation_authorization(
        enable_flag=True, i_am_authorized_flag=True, scope=s,
        outside_maintenance_window=False)


def test_maintenance_window_wrap():
    from datetime import datetime
    assert in_maintenance_window("22:00", "04:00", datetime(2026, 7, 13, 23, 0))
    assert in_maintenance_window("22:00", "04:00", datetime(2026, 7, 13, 2, 0))
    assert not in_maintenance_window("22:00", "04:00", datetime(2026, 7, 13, 12, 0))
    assert in_maintenance_window("09:00", "17:00", datetime(2026, 7, 13, 12, 0))
    assert not in_maintenance_window("09:00", "17:00", datetime(2026, 7, 13, 18, 0))
