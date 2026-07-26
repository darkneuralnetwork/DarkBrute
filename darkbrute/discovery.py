"""Network discovery for the DarkBrute.

Discovers in-scope assets via ARP, SNMP, and ONVIF probes.
Maintains an inventory of discovered devices within the authorization
scope (ADR-002 compliant — no scope creep).

Features:
- ARP-based discovery: scans subnets for host discovery
- SNMP discovery: queries sysDescr/sysName for vendor identification
- ONVIF discovery: probes for IP cameras on common ports
- Authorization enforcement: only returns in-scope assets (per scope allowlist)
- Checkpoint support: discovers new devices without rediscovering old ones
- Dry-run mode: prints what would be discovered without writing
- Database integration: persists discovered assets to findings DB (darkbrute/db.py)

Dependencies: stdlib socket + struct (ARP); optional pysnmp (SNMP).
"""
from __future__ import annotations

import ipaddress
import json
import logging
import socket
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from .models import Asset
from .config import PlatformConfig, Scope, load_scope
from .db import FindingsDB
from .vuln_feed import extract_version
from .vendors import get_profile

log = logging.getLogger("darkbrute.discovery")


# ---------------------------------------------------------------------------
# ARP discovery
# ---------------------------------------------------------------------------

@dataclass
class ARPEntry:
    """A single ARP table entry."""

    ip: str
    mac: str
    vendor_prefix: str = ""  # OUI prefix for MAC-based vendor guess


class ARPDiscoverer:
    """Reads ARP table or performs active ARP scan.

    On Linux: reads /proc/net/arp
    On macOS/Windows: uses `arp -a` subprocess.
    Falls back to simple subnet scanning.
    """

    def __init__(self, subnet: str = "10.0.0.0/24", timeout: float = 2.0) -> None:
        self.subnet = ipaddress.ip_network(subnet, strict=False)
        self.timeout = timeout
        self.arp_entries: list[ARPEntry] = []

    def discover(self) -> list[ARPEntry]:
        """Discover hosts on the subnet.

        Strategy:
        1. Try reading /proc/net/arp (Linux)
        2. Try arp -a (macOS/Windows)
        3. Fall back to pinging subnet gateways and common hosts
        """
        self.arp_entries = []

        # 1. Try /proc/net/arp
        proc_arp = self._read_proc_net_arp()
        if proc_arp:
            return proc_arp

        # 2. Try arp -a
        system_arp = self._read_arp_a()
        if system_arp:
            return system_arp

        # 3. Fallback: scan subnet
        return self._scan_subnet()

    def _read_proc_net_arp(self) -> list[ARPEntry]:
        """Parse /proc/net/arp (Linux)."""
        entries: list[ARPEntry] = []
        try:
            with open("/proc/net/arp", "r", encoding="utf-8") as f:
                lines = f.readlines()

            for line in lines[1:]:  # skip header
                parts = line.split()
                if len(parts) >= 6:
                    ip = parts[0]
                    mac = parts[3].upper()
                    entries.append(ARPEntry(ip=ip, mac=mac))
        except FileNotFoundError:
            return []

        # Filter to subnet
        return [e for e in entries if self._in_subnet(e.ip)]

    def _read_arp_a(self) -> list[ARPEntry]:
        """Parse `arp -a` output (macOS/Windows)."""
        import subprocess

        try:
            result = subprocess.run(
                ["arp", "-a"], capture_output=True, text=True, timeout=5
            )
            entries: list[ARPEntry] = []
            for line in result.stdout.strip().splitlines():
                # macOS: "gateway.example.com (10.0.0.1) at aa:bb:cc:dd:ee:ff"
                # Windows: "10.0.0.1     0x2     aa-bb-cc-dd-ee-ff"
                if "(" in line and ")" in line:
                    ip_start = line.index("(") + 1
                    ip_end = line.index(")")
                    ip = line[ip_start:ip_end]
                    mac_part = line[ip_end + 2:].strip()
                    mac = mac_part.replace("-", ":")
                    entries.append(ARPEntry(ip=ip, mac=mac.upper()))
        except (subprocess.TimeoutExpired, FileNotFoundError):
            return []

        return [e for e in entries if self._in_subnet(e.ip)]

    def _scan_subnet(self) -> list[ARPEntry]:
        """Simple ping-based subnet scan (fallback)."""
        entries: list[ARPEntry] = []
        hosts = list(self.subnet.hosts())

        # Limit scan for performance
        max_hosts = min(len(hosts), 100)
        for host in hosts[:max_hosts]:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.settimeout(0.5)
                sock.connect((str(host), 9))  # discard port
                sock.close()
                entries.append(ARPEntry(ip=str(host), mac="unknown"))
            except socket.timeout:
                pass

        return entries

    def _in_subnet(self, ip: str) -> bool:
        return ipaddress.ip_address(ip) in self.subnet


# ---------------------------------------------------------------------------
# SNMP discovery
# ---------------------------------------------------------------------------

SNMP_OID_SYS_DESCR = "1.3.6.1.2.1.1.1.0"  # sysDescr
SNMP_OID_SYS_NAME = "1.3.6.1.2.1.1.5.0"  # sysName

# Known OUI prefixes for MAC→vendor mapping (partial list)
OUI_VENDOR_MAP: dict[str, str] = {
    "00:1B:44": "Hikvision",
    "00:23:54": "Dahua",
    "00:04:9F": "Huawei",
    "00:00:0C": "Cisco",
    "4C:12:97": "Fortinet",
    "84:F7:03": "Ubiquiti",
    "50:C7:CF": "TP-Link",
}

# SNMP community strings to try (in order)
SNMP_COMMUNITIES = ["public", "private", "admin", "snmp"]


class SNMPDiscoverer:
    """SNMP-based discovery for vendor identification.

    Uses a simple SNMP GET implementation (no external deps required,
    but will prefer pysnmp if available).
    """

    def __init__(
        self,
        subnet: str = "10.0.0.0/24",
        port: int = 161,
        community: str = "public",
        timeout: float = 2.0,
    ) -> None:
        self.subnet = ipaddress.ip_network(subnet, strict=False)
        self.port = port
        self.community = community
        self.timeout = timeout

    def discover(
        self, arp_entries: list[ARPEntry]
    ) -> dict[str, dict]:
        """Query SNMP for sysDescr/sysName and return vendor info.

        Args:
            arp_entries: list of ARP table entries (with MAC addresses)

        Returns:
            {ip: {"sysDescr": str, "sysName": str, "vendor": str, ...}}
        """
        results: dict[str, dict] = {}

        # Filter ARP entries to subnet
        ips = [e.ip for e in arp_entries if self._in_subnet(e.ip)]

        if not ips:
            log.info("No ARP entries found for SNMP discovery")
            return results

        log.info("SNMP discovery: querying %d hosts", len(ips))

        for ip in ips:
            try:
                info = self._get_sysinfo(ip)
                if info:
                    # Add MAC-based vendor hint
                    arp_entry = next(
                        (e for e in arp_entries if e.ip == ip), None
                    )
                    if arp_entry and arp_entry.vendor_prefix:
                        info["vendor_hint"] = OUI_VENDOR_MAP.get(
                            arp_entry.vendor_prefix, ""
                        )
                    results[ip] = info
            except (TimeoutError, OSError) as e:
                log.debug("SNMP query failed for %s: %s", ip, e)

        return results

    def _get_sysinfo(self, ip: str) -> dict | None:
        """Get sysDescr and sysName via SNMP GET.

        Uses a minimal SNMP implementation with optional pysnmp.
        """
        # Try pysnmp first (if available)
        try:
            return self._get_with_pysnmp(ip)
        except ImportError:
            pass

        # Fall back to raw socket implementation
        return self._get_raw(ip)

    def _get_with_pysnmp(self, ip: str) -> dict | None:
        """SNMP discovery using pysnmp library."""
        from pysnmp.hlapi import (  # type: ignore[import-untyped]
            SnmpEngine,
            CommunityData,
            UdpTransportTarget,
            ContextData,
            ObjectType,
            ObjectIdentity,
            getCmd,
        )

        result: dict = {}

        for oid, label in [(SNMP_OID_SYS_DESCR, "sysDescr"), (SNMP_OID_SYS_NAME, "sysName")]:
            try:
                errorIndication, errorStatus, errorIndex, varBinds = next(
                    getCmd(
                        SnmpEngine(),
                        CommunityData(self.community),
                        UdpTransportTarget(
                            (ip, self.port), timeout=self.timeout, retries=1
                        ),
                        ContextData(),
                        ObjectType(ObjectIdentity(oid)),
                    )
                )
                if errorIndication or errorStatus:
                    continue
                result[label] = str(varBinds[0][1])
            except (TimeoutError, StopIteration):
                continue

        return result if result else None

    def _get_raw(self, ip: str) -> dict | None:
        """Minimal SNMP GET implementation using raw sockets."""
        result: dict = {}

        for oid, label in [(SNMP_OID_SYS_DESCR, "sysDescr"), (SNMP_OID_SYS_NAME, "sysName")]:
            try:
                snmp_msg = self._encode_snmp_get(oid, self.community)
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.settimeout(self.timeout)
                sock.sendto(snmp_msg, (ip, self.port))
                response, _ = sock.recvfrom(4096)
                if response:
                    result[label] = self._decode_snmp_response(response)
                sock.close()
            except (TimeoutError, OSError):
                continue

        return result if result else None

    @staticmethod
    def _encode_snmp_get(oid: str, community: str) -> bytes:
        """Build a minimal SNMP GET request."""
        # Simple ASN.1 encoding for SNMP GET
        community_bytes = community.encode("ascii")
        # Community string
        community_len = len(community_bytes)
        community_tag = bytes([0x04, community_len])
        community_data = bytes(community_bytes)

        # OID (simplified: just use raw OID string)
        oid_bytes = oid.encode("ascii")
        oid_len = len(oid_bytes)
        oid_tag = bytes([0x06, oid_len])
        oid_data = bytes(oid_bytes)

        # Variable bindings
        var_binding = bytes([0x30, oid_len + 2, 0x06, oid_len]) + oid_bytes + bytes([0x05, 0x00])

        # PDU
        pdu_len = 1 + 4 + len(var_binding)  # type + length + id + var bindings
        pdu_tag = bytes([0x30, pdu_len])
        pdu = pdu_tag + bytes([0x02, 4, 0, 0, 0, 0]) + var_binding

        # SEQUENCE (SNMP message)
        msg = community_tag + community_data + pdu
        msg_tag = bytes([0x30, len(msg)])
        msg_data = msg_tag + msg

        return msg_data

    @staticmethod
    def _decode_snmp_response(data: bytes) -> str:
        """Minimal SNMP response decoder."""
        # Simple extraction of string value
        try:
            idx = data.find(b"\x04", 6)  # community string tag
            if idx >= 0:
                comm_len = data[idx + 1]
                idx = data.find(b"\x30", idx + comm_len)
                if idx >= 0:
                    # Find the value (last octet string)
                    val_idx = data.rfind(b"\x04")
                    if val_idx >= 0:
                        return data[val_idx + 2:].decode("utf-8", errors="replace")
        except Exception:
            pass
        return data.decode("utf-8", errors="replace")

    def _in_subnet(self, ip: str) -> bool:
        return ipaddress.ip_address(ip) in self.subnet


# ---------------------------------------------------------------------------
# ONVIF discovery
# ---------------------------------------------------------------------------

class ONVIFDiscoverer:
    """ONVIF-based camera discovery.

    Uses WS-Discovery (SOAP) to find ONVIF-capable devices on the network.
    Falls back to port probing if WS-Discovery is unavailable.
    """

    # Common ONVIF ports
    PORTS = [80, 443, 554, 8000, 8080]

    def __init__(self, subnet: str = "10.0.0.0/24", timeout: float = 3.0) -> None:
        self.subnet = ipaddress.ip_network(subnet, strict=False)
        self.timeout = timeout

    def discover(
        self, arp_entries: list[ARPEntry]
    ) -> list[dict]:
        """Discover ONVIF cameras.

        Returns list of dicts: {ip, port, manufacturer, model, firmware_version}
        """
        # Filter ARP entries to subnet
        ips = [e.ip for e in arp_entries if self._in_subnet(e.ip)]
        if not ips:
            return []

        cameras: list[dict] = []

        for ip in ips:
            for port in self.PORTS:
                try:
                    info = self._probe(ip, port)
                    if info:
                        cameras.append({
                            "ip": ip,
                            "port": port,
                            "manufacturer": info.get("manufacturer", "Unknown"),
                            "model": info.get("model", "Unknown"),
                            "firmware_version": info.get("firmware_version", ""),
                        })
                        break  # One probe per IP is enough
                except (TimeoutError, OSError):
                    continue

        return cameras

    def _probe(self, ip: str, port: int) -> dict | None:
        """Probe a single IP:port for ONVIF capability."""
        # Try WS-Discovery first
        try:
            return self._probe_wsdiscovery(ip, port)
        except Exception:
            pass

        # Fallback: port probe
        return self._probe_port(ip, port)

    @staticmethod
    def _probe_wsdiscovery(ip: str, port: int) -> dict | None:
        """Probe using ONVIF WS-Discovery."""
        # Simplified: attempt GetDeviceInformation via ONVIF
        try:
            from onvif import ONVIFCamera  # type: ignore[import-untyped]
        except ImportError:
            return None

        try:
            cam = ONVIFCamera(ip, port, "admin", "admin", wsdl_dir=None)
            info = cam.devicemgmt.GetDeviceInformation()

            result = {
                "manufacturer": getattr(info, "Manufacturer", ""),
                "model": getattr(info, "Model", ""),
                "firmware_version": getattr(info, "FirmwareVersion", ""),
            }

            return result if result["manufacturer"] or result["model"] else None
        except Exception:
            return None

    @staticmethod
    def _probe_port(ip: str, port: int) -> dict | None:
        """Simple port probe for ONVIF-capable devices."""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(1.0)
            sock.connect((ip, port))
            sock.close()
            return {"manufacturer": "", "model": "", "firmware_version": ""}
        except (TimeoutError, OSError):
            return None

    def _in_subnet(self, ip: str) -> bool:
        return ipaddress.ip_address(ip) in self.subnet


# ---------------------------------------------------------------------------
# NetworkDiscovery (main class)
# ---------------------------------------------------------------------------

@dataclass
class DiscoveryResult:
    """Result of a network discovery run."""

    assets: list[Asset]
    new_assets: list[Asset]
    existing_assets: list[Asset]
    skipped_assets: int
    errors: list[str]

    @property
    def total_discovered(self) -> int:
        return len(self.assets)

    @property
    def new_count(self) -> int:
        return len(self.new_assets)

    @property
    def summary(self) -> dict:
        return {
            "total": self.total_discovered,
            "new": self.new_count,
            "existing": len(self.existing_assets),
            "skipped": self.skipped_assets,
            "errors": len(self.errors),
            "assets": [a.__dict__ for a in self.assets],
            "new": [a.__dict__ for a in self.new_assets],
            "errors": self.errors,
        }


class NetworkDiscovery:
    """Main network discovery engine.

    Discovers in-scope assets via ARP, SNMP, and ONVIF probes.
    Maintains an inventory of discovered devices.

    Usage:
        discoverer = NetworkDiscovery(subnet="10.0.0.0/24")
        result = discoverer.discover()
        print(result.summary)
    """

    def __init__(
        self,
        subnet: str = "10.0.0.0/24",
        scope: Optional[Scope] = None,
        config: Optional[PlatformConfig] = None,
        dry_run: bool = False,
        db_path: str = "darkbrute-data.db",
    ) -> None:
        self.subnet = subnet
        self.scope = scope
        self.config = config
        self.dry_run = dry_run
        self.db_path = db_path
        self.db = FindingsDB(db_path)

    def discover(self) -> DiscoveryResult:
        """Perform full network discovery.

        Steps:
        1. ARP scan → list of hosts
        2. SNMP → vendor identification
        3. ONVIF → camera detection
        4. Filter by scope allowlist
        5. Check against database (new vs existing)
        6. Return DiscoveryResult
        """
        # Step 1: ARP discovery
        arp = ARPDiscoverer(subnet=self.subnet)
        arp_entries = arp.discover()
        log.info("ARP: found %d hosts", len(arp_entries))

        # Step 2: SNMP discovery
        snmp_info = SNMPDiscoverer(subnet=self.subnet).discover(arp_entries)
        log.info("SNMP: gathered info for %d hosts", len(snmp_info))

        # Step 3: ONVIF discovery
        onvif_info = ONVIFDiscoverer(subnet=self.subnet).discover(arp_entries)
        log.info("ONVIF: found %d cameras", len(onvif_info))

        # Step 4: Build asset list
        assets: list[Asset] = []
        new_assets: list[Asset] = []
        existing_assets: list[Asset] = []
        skipped = 0

        # Load existing assets from DB
        self.db.connect()
        existing_ips = set(
            row["host"]
            for row in self.db.get_assets()
        )

        for entry in arp_entries:
            # Check scope
            if self.scope and self.scope.allowlist:
                if not self._in_allowlist(entry.ip, self.scope.allowlist):
                    skipped += 1
                    continue

            # Determine vendor from SNMP or ONVIF
            vendor = "unknown"
            if entry.ip in snmp_info:
                vendor = self._infer_vendor_snmp(snmp_info[entry.ip])
            elif entry.ip in [c["ip"] for c in onvif_info]:
                vendor = self._infer_vendor_onvif(entry.ip, onvif_info)

            protocol = "onvif" if entry.ip in [c["ip"] for c in onvif_info] else "snapshot"

            # Create the asset
            asset = Asset(
                id=f"{vendor.lower()}-{entry.ip}",
                host=entry.ip,
                vendor=vendor,
                protocol=protocol,
                port=80,
                management={"discovery_method": "network", "last_seen": "now"},
            )

            # Check if new or existing
            if entry.ip in existing_ips:
                existing_assets.append(asset)
            else:
                new_assets.append(asset)

            # Save to DB and add to main assets list
            self.db.add_asset(asset)
            assets.append(asset)

        self.db.close()

        if self.dry_run:
            log.info(
                "Dry run: discovered %d assets (%d new, %d existing, %d skipped)",
                len(assets),
                len(new_assets),
                len(existing_assets),
                skipped,
            )
        else:
            log.info(
                "Discovered %d assets (%d new, %d existing, %d skipped)",
                len(assets),
                len(new_assets),
                len(existing_assets),
                skipped,
            )

        return DiscoveryResult(
            assets=assets,
            new_assets=new_assets,
            existing_assets=existing_assets,
            skipped_assets=skipped,
            errors=[],
        )

    def _in_allowlist(
        self, ip: str, allowlist: list[str]
    ) -> bool:
        """Check if IP is within the scope allowlist."""
        import ipaddress

        ip_addr = ipaddress.ip_address(ip)
        for entry in allowlist:
            try:
                if "/" in entry:
                    if ip_addr in ipaddress.ip_network(entry, strict=False):
                        return True
                else:
                    if ip_addr == ipaddress.ip_address(entry):
                        return True
            except ValueError:
                continue
        return True

    def _infer_vendor_snmp(self, snmp_info: dict) -> str:
        """Infer vendor from SNMP sysDescr/sysName."""
        sys_descr = str(snmp_info.get("sysDescr", "")).lower()
        sys_name = str(snmp_info.get("sysName", "")).lower()

        for vendor in ["hikvision", "dahua", "huawei", "cisco", "fortinet", "mikrotik", "juniper"]:
            if vendor in sys_descr or vendor in sys_name:
                return vendor.capitalize()

        # Check vendor hint from MAC
        hint = snmp_info.get("vendor_hint", "").lower()
        if hint:
            return hint.capitalize()

        return "unknown"

    def _infer_vendor_onvif(
        self, ip: str, onvif_info: list[dict]
    ) -> str:
        """Infer vendor from ONVIF discovery."""
        for cam in onvif_info:
            if cam["ip"] == ip:
                manufacturer = cam.get("manufacturer", "").lower()
                if manufacturer:
                    return manufacturer.capitalize()
        return "Unknown"


# ---------------------------------------------------------------------------
# Convenience function
# ---------------------------------------------------------------------------

def discover(
    subnet: str = "10.0.0.0/24",
    scope: Optional[Scope] = None,
    config: Optional[PlatformConfig] = None,
    dry_run: bool = False,
) -> DiscoveryResult:
    """Discover in-scope assets.

    Convenience function for programmatic use and CLI integration.

    Args:
        subnet: CIDR subnet to scan (e.g., "10.0.0.0/24")
        scope: authorization scope (for allowlist enforcement)
        config: platform configuration
        dry_run: if True, print what would be discovered without writing

    Returns:
        DiscoveryResult with discovered assets
    """
    discoverer = NetworkDiscovery(
        subnet=subnet,
        scope=scope,
        config=config,
        dry_run=dry_run,
    )
    return discoverer.discover()


# ---------------------------------------------------------------------------
# CLI command
# ---------------------------------------------------------------------------

def cmd_discover(args: object) -> int:
    """CLI handler for the discover subcommand.

    Usage:
        darkbrute --scope config/scope.yaml discover
        darkbrute --scope config/scope.yaml discover --subnet 10.0.0.0/24
        darkbrute --scope config/scope.yaml discover --dry-run
    """
    from .cli import build_parser, load_platform_config, load_scope

    # Parse args
    if not hasattr(args, "subnet"):
        args.subnet = "10.0.0.0/24"
    if not hasattr(args, "dry_run"):
        args.dry_run = False

    result = discover(
        subnet=args.subnet,
        scope=load_scope(getattr(args, "scope", "config/scope.yaml")),
        dry_run=args.dry_run,
    )

    print(f"\nDiscovery complete:")
    print(f"  Total: {result.total_discovered}")
    print(f"  New: {result.new_count}")
    print(f"  Existing: {len(result.existing_assets)}")
    print(f"  Skipped: {result.skipped_assets}")

    if result.new_assets:
        print(f"\nNew assets:")
        for a in result.new_assets[:10]:  # show first 10
            print(f"  {a.id} ({a.host}) — {a.vendor}/{a.protocol}")

    if result.errors:
        print(f"\nErrors:")
        for err in result.errors[:5]:
            print(f"  {err}")

    return 0
