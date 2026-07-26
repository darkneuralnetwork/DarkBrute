"""Tests for the plugin registry and extensibility."""
from __future__ import annotations

import pytest

from darkbrute.models import ConfigSnapshot, Finding, Severity
from darkbrute.plugins import (
    get_protocol_factory,
    get_vendor_factory,
    list_protocols,
    list_vendors,
    register_protocol,
    register_vendor,
)
from darkbrute.protocols import ProtocolAdapter, SnapshotAdapter, get_adapter
from darkbrute.vendors import VendorProfile, get_profile


class FakeVendorProfile(VendorProfile):
    def __init__(self):
        super().__init__(name="FakeVendor", default_credentials=[("admin", "admin")])

    def inspect(self, snapshot):
        return [Finding(snapshot.asset_id, "plugin finding", Severity.LOW, "plugin_test")]


class FakeProtocolAdapter(SnapshotAdapter):
    name = "fake_proto"


def test_register_and_lookup_vendor():
    register_vendor("fakevendor", FakeVendorProfile)
    factory = get_vendor_factory("fakevendor")
    assert factory is not None
    profile = factory()
    assert isinstance(profile, VendorProfile)
    assert profile.name == "FakeVendor"


def test_registered_vendor_used_by_get_profile():
    register_vendor("fakevendor", FakeVendorProfile)
    profile = get_profile("fakevendor")
    assert isinstance(profile, FakeVendorProfile)
    findings = profile.inspect(ConfigSnapshot(asset_id="x", source="snapshot"))
    assert any(f.category == "plugin_test" for f in findings)


def test_register_and_lookup_protocol():
    def factory(mgmt_store=None):
        return FakeProtocolAdapter(mgmt_store)

    register_protocol("fake_proto", factory)
    assert get_protocol_factory("fake_proto") is not None
    adapter = get_adapter("fake_proto")
    assert isinstance(adapter, FakeProtocolAdapter)


def test_list_includes_registered():
    register_vendor("zzz_test_vendor", FakeVendorProfile)
    assert "zzz_test_vendor" in list_vendors()


def test_builtin_still_works_alongside_plugins():
    register_vendor("fakevendor", FakeVendorProfile)
    # Built-in still accessible.
    profile = get_profile("mikrotik")
    assert profile.name == "MikroTik"
    # Plugin accessible.
    profile2 = get_profile("fakevendor")
    assert profile2.name == "FakeVendor"


def test_unknown_vendor_still_raises():
    with pytest.raises(ValueError):
        get_profile("nonexistent_vendor_xyz")


def test_unknown_protocol_still_raises():
    with pytest.raises(ValueError):
        get_adapter("nonexistent_proto_xyz")
