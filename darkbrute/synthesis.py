"""Config synthesis: convert structured vendor API results into inspectable
text + structured data.

These are PURE functions with no network or library dependencies, so they
can be unit-tested directly. The synthesized text is formatted to match the
existing inspector's rule patterns (insecure services, weak SNMP, default
account names).

IMPORTANT LIMITATION: vendor management APIs generally do NOT return
password values. Live fetch therefore detects service/hardening/SNMP
issues and default account NAMES, but cannot detect weak password VALUES.
For password-value checks, use exported config snapshots or the optional
bounded credential validator. See docs/INSPECTION.md.
"""
from __future__ import annotations

from typing import Any


def synthesize_routeros(
    users: list[dict],
    services: list[dict],
    snmp: list[dict],
    communities: list[dict],
) -> tuple[str, dict[str, Any]]:
    """Convert RouterOS API query results into inspectable config text.

    Args:
        users: result of /user (list of {name, group, ...}).
        services: result of /ip/service (list of {name, disabled, ...}).
        snmp: result of /snmp (list of {enabled, community, ...}).
        communities: result of /snmp/community (v7+; list of {name, ...}).
    """
    lines: list[str] = ["# Synthesized from RouterOS API"]

    # Users — names only (API does not expose password values).
    lines.append("/user")
    for u in users or []:
        name = str(u.get("name", "")).strip()
        if name:
            lines.append(f'set "{name}" group={u.get("group", "")}')

    # Services — drives insecure_service detection.
    lines.append("/ip service")
    svc_struct: dict[str, bool] = {}
    for s in services or []:
        name = str(s.get("name", "")).strip().lower()
        if not name:
            continue
        disabled = bool(s.get("disabled", False))
        svc_struct[name] = not disabled
        flag = "disabled=yes" if disabled else "disabled=no"
        extra = ""
        if name == "ssh" and not s.get("strong-crypto", True):
            extra = " strong-crypto=no"
        lines.append(f"set {name} {flag}{extra}")

    # SNMP — drives weak_snmp detection.
    lines.append("/snmp")
    snmp_struct: dict[str, Any] = {}
    for s in snmp or []:
        enabled = bool(s.get("enabled", False))
        comm = str(s.get("community", "")).strip()
        snmp_struct["enabled"] = enabled
        if comm:
            snmp_struct["community"] = comm
            lines.append(f"set enabled={'yes' if enabled else 'no'} community={comm}")
        else:
            lines.append(f"set enabled={'yes' if enabled else 'no'}")
    for c in communities or []:
        cname = str(c.get("name", "")).strip()
        if cname:
            snmp_struct["community"] = cname
            lines.append(f"/snmp community set {cname}")

    text = "\n".join(lines) + "\n"
    structured: dict[str, Any] = {
        "users": [{"user": u.get("name", "")} for u in (users or []) if u.get("name")],
        "snmp": snmp_struct,
    }
    if svc_struct:
        structured["services"] = svc_struct
    return text, structured


def parse_hikvision_users_xml(xml_text: str) -> list[dict[str, str]]:
    """Extract user names/levels from Hikvision ISAPI /Security/users XML.

    Uses stdlib xml.etree (no external dep). Returns list of
    {user, level} dicts. Tag names are namespaced in real responses;
    we match by local name to be robust.
    """
    import xml.etree.ElementTree as ET

    out: list[dict[str, str]] = []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return out

    def _local(tag: str) -> str:
        return tag.split("}", 1)[-1].lower() if "}" in tag else tag.lower()

    # Find all User elements.
    for elem in root.iter():
        if _local(elem.tag) == "user":
            user: dict[str, str] = {}
            for child in elem:
                ln = _local(child.tag)
                if ln == "username":
                    user["user"] = (child.text or "").strip()
                elif ln in ("userlevel", "level"):
                    user["level"] = (child.text or "").strip()
            if user.get("user"):
                out.append(user)
    return out


def synthesize_camera(
    users: list[dict[str, str]],
    raw_xml: str = "",
    services: dict[str, bool] | None = None,
) -> tuple[str, dict[str, Any]]:
    """Build inspectable text for HTTP-based cameras (Hikvision/Dahua).

    Combines parsed user names, raw config XML (for substring matching of
    services like telnet/http), and any known service flags.
    """
    lines: list[str] = ["# Synthesized from camera ISAPI/HTTP"]
    if users:
        lines.append("users:")
        for u in users:
            lines.append(f"  user={u.get('user', '')} level={u.get('level', '')}")
    svc = services or {}
    if svc:
        lines.append("services:")
        for k, v in svc.items():
            lines.append(f"  {k}={str(v).lower()}")

    # Include raw XML so substring rules (telnet/http/public) can match.
    combined = "\n".join(lines)
    if raw_xml:
        combined += "\n# --- raw configurationData ---\n" + raw_xml

    structured: dict[str, Any] = {
        "users": [{"user": u.get("user", "")} for u in users if u.get("user")],
    }
    if svc:
        structured["services"] = svc
    return combined, structured
