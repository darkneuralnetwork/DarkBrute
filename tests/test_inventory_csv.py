import pytest

from darkbrute.config import ConfigError, load_csv_inventory, load_inventory_auto


CSV_TEXT = (
    "id,host,vendor,protocol,port,snapshot_file,management.auth_path\n"
    "mk1,10.0.0.2,mikrotik,routeros,8728,./snapshots/mikrotik-site-a.rsc,/api/x\n"
    "hik1,10.0.0.50,hikvision,http_digest,80,,/ISAPI/System/deviceInfo\n"
)


def test_load_csv_inventory(tmp_path):
    f = tmp_path / "inv.csv"
    f.write_text(CSV_TEXT, encoding="utf-8")
    assets = load_csv_inventory(f)
    assert len(assets) == 2
    a = assets[0]
    assert a.id == "mk1" and a.host == "10.0.0.2" and a.vendor == "mikrotik"
    assert a.port == 8728
    assert a.management["snapshot_file"] == "./snapshots/mikrotik-site-a.rsc"
    assert a.management["auth_path"] == "/api/x"
    assert assets[1].port == 80


def test_load_inventory_auto_csv_dispatch(tmp_path):
    f = tmp_path / "inv.csv"
    f.write_text(CSV_TEXT, encoding="utf-8")
    assets = load_inventory_auto(f)
    assert len(assets) == 2


def test_load_inventory_auto_yaml_dispatch(tmp_path):
    f = tmp_path / "inv.yaml"
    f.write_text("assets:\n  - id: y1\n    host: 10.0.0.9\n    vendor: mikrotik\n    protocol: snapshot\n", encoding="utf-8")
    assets = load_inventory_auto(f)
    assert len(assets) == 1 and assets[0].id == "y1"


def test_load_csv_missing_file_raises(tmp_path):
    with pytest.raises(ConfigError):
        load_csv_inventory(tmp_path / "nope.csv")
