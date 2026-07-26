"""Configuration and scope loading.

Config drives platform behavior; the scope file enforces authorization.
Both are YAML. The scope is mandatory for every operation.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .models import Asset
from .secrets import SecretsConfig
from .vuln_feed import VulnerabilityFeed, load_vuln_feed


class ConfigError(Exception):
    pass


@dataclass
class RateLimitConfig:
    global_per_second: float = 4.0
    per_host_min_interval_seconds: float = 5.0


@dataclass
class RetryConfig:
    max_attempts: int = 2
    backoff_seconds: float = 5.0


@dataclass
class MaintenanceWindow:
    enabled: bool = False
    start: str = "22:00"
    end: str = "04:00"


@dataclass
class PlatformConfig:
    max_concurrency: int = 8
    per_host_concurrency: int = 1
    task_timeout_seconds: float = 60.0
    retry: RetryConfig = field(default_factory=RetryConfig)
    rate_limit: RateLimitConfig = field(default_factory=RateLimitConfig)
    maintenance_window: MaintenanceWindow = field(default_factory=MaintenanceWindow)
    inspection_source: str = "snapshot"
    snapshot_dir: str = "./snapshots"
    cv_enabled: bool = False
    cv_max_attempts_per_host: int = 3
    cv_min_interval_seconds: float = 5.0
    cv_dry_run: bool = False
    report_out_dir: str = "./reports"
    report_formats: list[str] = field(default_factory=lambda: ["json", "html"])
    secrets: SecretsConfig = field(default_factory=SecretsConfig)
    vuln_feed: VulnerabilityFeed = field(default_factory=VulnerabilityFeed)
    vuln_catalog_path: str = ""
    # TLS validation options (for management API connections)
    tls_verify: bool = False
    tls_ca_file: str = ""
    tls_pin_sha256: str = ""
    # Findings database
    db_path: str = "darkbrute-data.db"


def load_platform_config(path: str | Path) -> PlatformConfig:
    p = Path(path)
    if not p.exists():
        raise ConfigError(f"Config file not found: {path}")
    raw = yaml.safe_load(p.read_text()) or {}

    rl = raw.get("rate_limit", {}) or {}
    rt = raw.get("retry", {}) or {}
    mw = raw.get("maintenance_window", {}) or {}
    insp = raw.get("inspection", {}) or {}
    cv = raw.get("credential_validation", {}) or {}
    rep = raw.get("reporting", {}) or {}
    sec = raw.get("secrets", {}) or {}
    v = sec.get("vault", {}) or {}
    vfeed = raw.get("vulnerability_feed", {}) or {}

    vuln_catalog_path = str(vfeed.get("catalog_path", ""))
    feed = (
        load_vuln_feed(vuln_catalog_path)
        if vuln_catalog_path
        else VulnerabilityFeed()
    )

    return PlatformConfig(
        max_concurrency=int(raw.get("platform", {}).get("max_concurrency", 8)),
        per_host_concurrency=int(raw.get("platform", {}).get("per_host_concurrency", 1)),
        task_timeout_seconds=float(raw.get("platform", {}).get("task_timeout_seconds", 60)),
        retry=RetryConfig(
            max_attempts=rt.get("max_attempts", 2),
            backoff_seconds=float(rt.get("backoff_seconds", 5.0)),
        ),
        rate_limit=RateLimitConfig(
            global_per_second=rl.get("global_per_second", 4),
            per_host_min_interval_seconds=rl.get("per_host_min_interval_seconds", 5),
        ),
        maintenance_window=MaintenanceWindow(
            enabled=mw.get("enabled", False),
            start=str(mw.get("start", "22:00")),
            end=str(mw.get("end", "04:00")),
        ),
        inspection_source=str(insp.get("source", "snapshot")),
        snapshot_dir=str(insp.get("snapshot_dir", "./snapshots")),
        cv_enabled=cv.get("enabled", False),
        cv_max_attempts_per_host=int(cv.get("max_attempts_per_host", 3)),
        cv_min_interval_seconds=float(cv.get("min_interval_seconds", 5)),
        cv_dry_run=cv.get("dry_run", False),
        report_out_dir=str(rep.get("out_dir", "./reports")),
        report_formats=list(rep.get("formats", ["json", "html"])),
        tls_verify=bool(raw.get("tls_verify", False)),
        tls_ca_file=str(raw.get("tls_ca_file", "")),
        tls_pin_sha256=str(raw.get("tls_pin_sha256", "")),
        db_path=str(raw.get("db_path", "darkbrute-data.db")),
    )


@dataclass
class Scope:
    """Authorization scope.

    Owner: who operates the tool.
    Allowlist: which hosts/CIDRs are authorized.
    Maintenance window: when live validation is allowed.
    """

    name: str = ""
    owner: str = ""
    allowlist: list[str] = field(default_factory=list)
    maintenance_window_required: bool = False
    vendors: list[str] = field(default_factory=list)
    authorization: str = ""


def load_scope(path: str | Path = "config/scope.yaml") -> Scope:
    """Load scope from a YAML file."""
    p = Path(path)
    if not p.exists():
        raise ConfigError(f"Scope file not found: {path}")
    raw = yaml.safe_load(p.read_text()) or {}
    owner = str(raw.get("owner", ""))
    allowlist = list(raw.get("allowlist", []))
    name = str(raw.get("name", ""))
    mw_required = bool(raw.get("maintenance_window_required", False))
    return Scope(name=name, owner=owner, allowlist=allowlist, maintenance_window_required=mw_required, authorization=str(raw.get("authorization", "")))


def validate_config(path: str = "config/config.yaml") -> list[str]:
    """Validate the platform configuration file.
    
    Returns a list of issues (empty = valid).
    Each issue is a string: "level: message" (level is info/warning/error).
    """
    issues: list[str] = []
    
    try:
        p = Path(path)
        if not p.exists():
            return [f"error: config file not found: {path}"]
        
        raw = yaml.safe_load(p.read_text()) or {}
        platform = raw.get("platform", {}) or {}
        rate = raw.get("rate_limit", {}) or {}
        maintenance = raw.get("maintenance_window", {}) or {}
        inspection = raw.get("inspection", {}) or {}
        cv = raw.get("credential_validation", {}) or {}
        reporting = raw.get("reporting", {}) or {}
        
        # Platform config
        mc = platform.get("max_concurrency", 8)
        if mc < 1:
            issues.append("warning: max_concurrency < 1, will default to 1")
        elif mc > 128:
            issues.append("warning: max_concurrency > 128, may cause resource pressure")
        
        phc = platform.get("per_host_concurrency", 1)
        if phc < 1:
            issues.append("warning: per_host_concurrency < 1, will default to 1")
        elif phc > mc:
            issues.append("info: per_host_concurrency > max_concurrency (acceptable)")
        
        timeout = platform.get("task_timeout_seconds", 60)
        if timeout < 10:
            issues.append("warning: task_timeout_seconds < 10, may cause premature timeouts")
        
        # Rate limit config
        gps = rate.get("global_per_second", 4)
        if gps < 0.1:
            issues.append("warning: global_per_second < 0.1, will be very slow")
        elif gps > 100:
            issues.append("info: global_per_second > 100, may be aggressive for production")
        
        phmi = rate.get("per_host_min_interval_seconds", 5)
        if phmi < 1:
            issues.append("warning: per_host_min_interval < 1s, may be too aggressive for some devices")
        elif phmi > 60:
            issues.append("warning: per_host_min_interval > 60s, may be too slow")
        
        # Maintenance window
        mw_enabled = maintenance.get("enabled", False)
        if mw_enabled:
            start = maintenance.get("start", "22:00")
            end = maintenance.get("end", "04:00")
            for name, val in [("start", start), ("end", end)]:
                parts = val.split(":")
                if len(parts) != 2:
                    issues.append(f"error: maintenance_window.{name} has invalid format: {val}")
                else:
                    try:
                        h, m = int(parts[0]), int(parts[1])
                        if not (0 <= h <= 23 and 0 <= m <= 59):
                            issues.append(f"error: maintenance_window.{name} out of range: {val}")
                    except ValueError:
                        issues.append(f"error: maintenance_window.{name} has non-numeric value: {val}")
        
        # Inspection config
        insp_source = inspection.get("source", "snapshot")
        if insp_source not in ("api", "snapshot"):
            issues.append(f"warning: inspection.source='{insp_source}', expected 'api' or 'snapshot'")
        
        snapshot_dir = inspection.get("snapshot_dir", "./snapshots")
        if snapshot_dir:
            sp = Path(snapshot_dir)
            if insp_source == "snapshot" and not sp.exists():
                issues.append(f"info: snapshot_dir '{snapshot_dir}' does not exist")
        
        # Credential validation config
        cv_enabled = cv.get("enabled", False)
        cv_max = cv.get("max_attempts_per_host", 3)
        if cv_enabled and cv_max < 2:
            issues.append(f"info: cv_max_attempts_per_host is very low ({cv_max}), consider 3-5")
        
        cv_interval = cv.get("min_interval_seconds", 5)
        if cv_enabled and cv_interval < 3:
            issues.append(f"info: cv_min_interval_seconds is low ({cv_interval}s), devices may not recover")
        
        # Reporting config
        out_dir = reporting.get("out_dir", "./reports")
        if out_dir:
            rp = Path(out_dir)
            if not rp.exists():
                issues.append(f"info: report out_dir '{out_dir}' does not exist (will be created)")
        
        formats = reporting.get("formats", ["json", "html"])
        valid_formats = {"json", "html", "executive", "txt"}
        for fmt in formats:
            if fmt not in valid_formats:
                issues.append(f"warning: report format '{fmt}' is not standard (supported: {valid_formats})")
        
        # Secrets config
        secrets = raw.get("secrets", {}) or {}
        vault_enabled = secrets.get("vault_enabled", False)
        if vault_enabled:
            vault_uri = secrets.get("vault_uri", "")
            if not vault_uri:
                issues.append("warning: vault_enabled is true but vault_uri is empty")
        
    except yaml.YAMLError as e:
        issues.append(f"error: YAML parse error: {e}")
    except Exception as e:
        issues.append(f"error: unexpected error: {e}")
    
    return issues


def validate_scope(path: str = "config/scope.yaml") -> list[str]:
    """Validate the authorization scope file.
    
    Returns a list of issues (empty = valid).
    """
    issues: list[str] = []
    
    try:
        p = Path(path)
        if not p.exists():
            return [f"error: scope file not found: {path}"]
        
        raw = yaml.safe_load(p.read_text()) or {}
        
        # Required fields
        if "owner" not in raw:
            issues.append("error: scope is missing 'owner' field")
        
        allowlist = raw.get("allowlist", [])
        if not allowlist:
            issues.append("warning: allowlist is empty, all assets allowed")
        else:
            # Validate allowlist entries
            import ipaddress
            for entry in allowlist:
                try:
                    if "/" in entry:
                        ipaddress.ip_network(entry, strict=False)
                    else:
                        ipaddress.ip_address(entry)
                except ValueError:
                    issues.append(f"warning: allowlist entry '{entry}' is not a valid IP/CIDR")
        
        maintenance_window = raw.get("maintenance_window", {})
        if maintenance_window and maintenance_window.get("required", False):
            mw = raw.get("maintenance_window", {})
            start = mw.get("start", "22:00")
            end = mw.get("end", "04:00")
            for name, val in [("start", start), ("end", end)]:
                parts = val.split(":")
                if len(parts) != 2:
                    issues.append(f"warning: maintenance_window.{name} has invalid format: {val}")
        
    except yaml.YAMLError as e:
        issues.append(f"error: YAML parse error: {e}")
    except Exception as e:
        issues.append(f"error: unexpected error: {e}")
    
    return issues


def load_inventory(path: str | Path = "config/assets.yaml") -> list[Asset]:
    """Load assets from a YAML or CSV file."""
    p = Path(path)
    if not p.exists():
        raise ConfigError(f"Inventory file not found: {path}")
    
    text = p.read_text()
    
    # Check for CSV first
    if p.suffix == ".csv":
        import csv
        assets = []
        for row in csv.DictReader(text.splitlines()):
            assets.append(Asset(
                id=str(row.get("id", row.get("asset_id", ""))),
                host=str(row.get("host", "")),
                vendor=str(row.get("vendor", "")),
                protocol=str(row.get("protocol", "")),
                port=int(row.get("port", 0)),
                management={k: v for k, v in row.items() 
                           if k not in ("id", "asset_id", "host", "vendor", "protocol", "port")},
            ))
        return assets
    
    raw = yaml.safe_load(text) or {}
    
    if isinstance(raw, list):
        # YAML list format
        assets = []
        for item in raw:
            if isinstance(item, dict):
                assets.append(Asset(
                    id=str(item.get("id", item.get("asset_id", ""))),
                    host=str(item.get("host", "")),
                    vendor=str(item.get("vendor", "")),
                    protocol=str(item.get("protocol", "")),
                    port=int(item.get("port", 0)),
                    management=item.get("management", {}),
                ))
            elif isinstance(item, str):
                host = item.split(":")[0]
                assets.append(Asset(id=host, host=host, vendor="", protocol="", port=0))
        return assets
    
    # YAML format: dict with optional 'assets' key
    asset_list = raw.get("assets", []) if isinstance(raw, dict) else raw
    assets = []
    for item in asset_list:
        if isinstance(item, dict):
            assets.append(Asset(
                id=str(item.get("id", item.get("asset_id", ""))),
                host=str(item.get("host", "")),
                vendor=str(item.get("vendor", "")),
                protocol=str(item.get("protocol", "")),
                port=int(item.get("port", 0)),
                management=item.get("management", {}),
            ))
        elif isinstance(item, str):
            # Simple string format: host or host:port
            if ":" in item:
                host, port_str = item.rsplit(":", 1)
                port = int(port_str)
            else:
                host = item
                port = 0
            assets.append(Asset(id=host, host=host, vendor="", protocol="", port=port))
    
    return assets


def load_inventory_auto(path: str | Path = "config/assets.yaml") -> list[Asset]:
    """Auto-detect YAML or CSV and load assets."""
    return load_inventory(path)


def load_csv_inventory(path: str | Path = "config/assets.csv") -> list[Asset]:
    """Load assets from a CSV file."""
    import csv
    
    p = Path(path)
    if not p.exists():
        raise ConfigError(f"CSV inventory file not found: {path}")
    
    assets = []
    with open(p, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            assets.append(Asset(
                id=str(row.get("id", row.get("asset_id", ""))),
                host=str(row.get("host", "")),
                vendor=str(row.get("vendor", "")),
                protocol=str(row.get("protocol", "")),
                port=int(row.get("port", 0)),
                management={k.replace("management.", ""): v for k, v in row.items() if k not in ("id", "asset_id", "host", "vendor", "protocol", "port")},
            ))
    
    return assets
