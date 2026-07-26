"""Command-line interface.

Subcommands:
  audit-config          Static config inspection (PRIMARY, no logins).
  validate-credentials  Optional, bounded live login check (opt-in flags).
  report                Re-render reports from a prior JSON result.
  export-audit          Export the audit log for SIEM ingestion (cef|jsonl).
  check-window          Report whether now is within the maintenance window.
  serve                 Start the read-mostly HTTP API (Bearer-token RBAC).
  run-scheduled         Cron-like scheduled scans (maintenance-window aware).
  resolve-secret        Resolve a secret reference (env:/vault:/file:) for debugging.
  list-vulns            List the firmware vulnerability catalog.
  list-defaults         List vendor default credentials (and optionally export).
  find                  Query findings from the database.
  trend                 Show findings trend over time.
  assets                List tracked assets from the database.
  discover              Discover in-scope assets via ARP/SNMP/ONVIF.
  brute                 Full credential bruteforcing for all vendors.
  export-db             Export findings database to JSON.

Every command requires --scope. Credential validation additionally requires
--enable-credential-validation, --i-am-authorized, and the `approver` role
(or a role granted RUN_CREDENTIAL_VALIDATION).
"""
from __future__ import annotations

import argparse
import asyncio
import logging
import sys
from pathlib import Path

from . import __version__
from .audit import AuditLog, export_audit
from .authorization import (
    AuthorizationError,
    authorize_assets,
    enforce_maintenance_window,
    in_maintenance_window,
    print_banner,
    require_credential_validation_authorization,
)
from .checkpoint import Checkpoint
from .config import (
    PlatformConfig,
    Scope,
    load_inventory_auto,
    load_platform_config,
    load_scope,
    validate_config,
    validate_scope,
)
from .inspectors import ConfigInspector, run_inspection
from .management import load_management_credentials
from .models import Finding, RunResult, Severity, utcnow
from .rbac import RBACError, Permission, require_permission
from .ratelimit import RateController
from .reporting import write_reports
from .scheduler import Scheduler
from .scheduled import (
    ScheduledRunner,
    ScheduleError,
    load_schedule,
    plan,
)
from .secrets import SecretError, build_secret_provider, resolve_secret
from .validators import CredentialValidator, ValidationOptions, load_credential_list, run_validation

log = logging.getLogger("darkbrute.cli")


def _setup_audit(config: PlatformConfig, scope: Scope, role: str) -> AuditLog:
    audit = AuditLog(Path(config.report_out_dir) / "audit.log", actor=scope.owner)
    audit.record(action="role", target="-", detail=f"actor_role={role}")
    return audit


def _make_runtime(config: PlatformConfig) -> tuple[Scheduler, RateController]:
    rate = RateController(
        config.rate_limit.global_per_second,
        config.rate_limit.per_host_min_interval_seconds,
    )
    return Scheduler(config, rate), rate


def _load_authorized(args, scope: Scope) -> list:
    assets = load_inventory_auto(args.inventory)
    authorized, rejected = authorize_assets(assets, scope)
    if rejected:
        log.warning("Refusing %d out-of-scope assets: %s",
                    len(rejected), ", ".join(a.id for a in rejected))
    return authorized


def _secret_provider(config: PlatformConfig):
    """Build the secret provider from config, or None if disabled/empty."""
    provider = build_secret_provider(config.secrets)
    return provider if len(provider) else None


def cmd_audit_config(args: argparse.Namespace, config: PlatformConfig, scope: Scope) -> int:
    print_banner()
    require_permission(args.role, Permission.RUN_INSPECTION)
    authorized = _load_authorized(args, scope)
    log.info("Auditing %d in-scope assets (static config inspection).", len(authorized))

    mgmt_store = load_management_credentials(
        getattr(args, "management_creds", None),
        secret_provider=_secret_provider(config),
    )
    if mgmt_store and not mgmt_store.empty:
        log.info("Management credentials loaded (%d entries) for live config fetch.", len(mgmt_store))
    audit = _setup_audit(config, scope, args.role)
    inspector = ConfigInspector(audit, mgmt_store=mgmt_store, vuln_feed=config.vuln_feed)
    scheduler, rate = _make_runtime(config)
    checkpoint = Checkpoint(args.checkpoint_file) if getattr(args, "resume", False) and args.checkpoint_file else None
    if checkpoint and getattr(args, "fresh", False):
        checkpoint.reset()
    result = asyncio.run(run_inspection(authorized, inspector, scheduler, rate, checkpoint))
    written = write_reports(result, config.report_out_dir, config.report_formats, scope.name)
    print(f"\nInspection complete. {len(result.findings)} findings. Reports: {', '.join(written)}")
    print(f"Audit log: {Path(config.report_out_dir) / 'audit.log'}")
    if checkpoint:
        print(f"Checkpoint: {checkpoint.path} ({len(checkpoint.completed())} done)")
    return 0


def cmd_validate_credentials(args: argparse.Namespace, config: PlatformConfig, scope: Scope) -> int:
    print_banner()
    # Authorization gate: flags + scope + privileged role.
    require_credential_validation_authorization(
        enable_flag=args.enable_credential_validation,
        i_am_authorized_flag=args.i_am_authorized,
        scope=scope,
        outside_maintenance_window=args.outside_maintenance_window,
    )
    require_permission(args.role, Permission.RUN_CREDENTIAL_VALIDATION)
    if not args.enable_credential_validation:
        print("Credential validation is OFF. Pass --enable-credential-validation (and "
              "--i-am-authorized) to opt in.", file=sys.stderr)
        return 2

    # Maintenance-window enforcement (hard block unless acknowledged).
    allowed, reason = enforce_maintenance_window(
        enabled=config.maintenance_window.enabled,
        start=config.maintenance_window.start,
        end=config.maintenance_window.end,
        outside_acknowledged=args.outside_maintenance_window,
    )
    if not allowed:
        print(f"BLOCKED: {reason}", file=sys.stderr)
        return 2
    log.info("Maintenance window: %s", reason)

    authorized = _load_authorized(args, scope)
    sp = _secret_provider(config)
    creds = load_credential_list(args.credential_list, secret_provider=sp)
    log.info("Loaded %d curated credentials. Per-host cap: %d. Dry-run: %s",
             len(creds), args.max_attempts_per_host, args.dry_run)

    options = ValidationOptions(
        enable=True,
        i_am_authorized=True,
        scope=scope,
        max_attempts_per_host=args.max_attempts_per_host,
        min_interval_seconds=args.min_interval_seconds,
        dry_run=args.dry_run,
        outside_maintenance_window=args.outside_maintenance_window,
    )

    audit = _setup_audit(config, scope, args.role)
    mgmt_store = load_management_credentials(
        getattr(args, "management_creds", None),
        secret_provider=sp,
    )
    validator = CredentialValidator(config, options, audit, mgmt_store=mgmt_store)
    scheduler, rate = _make_runtime(config)
    checkpoint = Checkpoint(args.checkpoint_file) if getattr(args, "resume", False) and args.checkpoint_file else None
    result = asyncio.run(run_validation(authorized, creds, validator, scheduler, rate, checkpoint))
    written = write_reports(result, config.report_out_dir, config.report_formats, scope.name)
    print(f"\nValidation complete. {len(result.findings)} findings. Reports: {', '.join(written)}")
    print(f"Audit log: {Path(config.report_out_dir) / 'audit.log'}")
    return 0


def cmd_report(args: argparse.Namespace, config: PlatformConfig, scope: Scope) -> int:
    """Re-render reports from a prior JSON result file."""
    import json
    p = Path(args.result_file)
    if not p.exists():
        print(f"Result file not found: {p}", file=sys.stderr)
        return 1
    data = json.loads(p.read_text(encoding="utf-8"))
    r = RunResult(
        started_at=__import__("datetime").datetime.fromisoformat(data["started_at"]),
        mode=data.get("mode", ""),
    )
    r.finished_at = (__import__("datetime").datetime.fromisoformat(data["finished_at"])
                     if data.get("finished_at") else None)
    r.assets_processed = data.get("assets_processed", 0)
    r.assets_failed = data.get("assets_failed", 0)
    r.notes = data.get("notes", [])
    for f in data.get("findings", []):
        r.add(Finding(
            asset_id=f["asset_id"], title=f["title"],
            severity=Severity(f["severity"]), category=f["category"],
            evidence=f.get("evidence", ""), remediation=f.get("remediation", ""),
        ))
    formats = args.formats.split(",") if args.formats else config.report_formats
    written = write_reports(r, args.out_dir or config.report_out_dir, formats, data.get("scope", scope.name))
    print(f"Reports written: {', '.join(written)}")
    return 0


def cmd_export_audit(args: argparse.Namespace, config: PlatformConfig, scope: Scope) -> int:
    require_permission(args.role, Permission.VIEW)
    audit = AuditLog(Path(config.report_out_dir) / "audit.log", actor=scope.owner)
    events = audit.read_all()
    text = export_audit(events, args.format)
    out = Path(args.out) if args.out else Path(config.report_out_dir) / f"audit-export.{args.format}"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text + ("\n" if text else ""), encoding="utf-8")
    print(f"Exported {len(events)} audit events to {out} (format={args.format})")
    return 0


def cmd_check_window(args: argparse.Namespace, config: PlatformConfig, scope: Scope) -> int:
    mw = config.maintenance_window
    now = utcnow().astimezone()
    if not mw.enabled:
        print("Maintenance windows are DISABLED in config.")
        return 0
    inside = in_maintenance_window(mw.start, mw.end, now)
    print(f"Maintenance window: {mw.start}-{mw.end}")
    print(f"Current local time:  {now.strftime('%H:%M')}")
    print(f"Inside window:       {'YES' if inside else 'NO'}")
    return 0 if inside else 1


def cmd_list_plugins(args: argparse.Namespace, config: PlatformConfig, scope: Scope) -> int:
    from .plugins import list_protocols, list_vendors
    from .vendors import get_profile
    from .protocols import get_adapter
    print("Registered vendors:")
    for v in list_vendors():
        print(f"  {v}")
    print("\nRegistered protocols:")
    for p in list_protocols():
        print(f"  {p}")
    print("\nBuilt-in vendors (always available): mikrotik, huawei, hikvision, dahua")
    print("Built-in protocols: snapshot, ssh, http_digest, routeros, onvif")
    print("\nTo add a plugin: register via entry points (darkbrute.vendors / darkbrute.protocols)")
    print("or call darkbrute.plugins.register_vendor/register_protocol programmatically.")
    return 0


def cmd_list_defaults(args: argparse.Namespace, config: PlatformConfig, scope: Scope) -> int:
    """List vendor default credentials, optionally export as a credential list.

    Shows each vendor's known default credentials. With --export, writes a
    curated-credentials.txt file (username:password format) suitable for the
    credential-validation module.
    """
    from .plugins import list_vendors
    from .vendors import get_profile, VendorProfile

    built_in = ["mikrotik", "huawei", "hikvision", "dahua"]
    all_vendors = sorted(set(built_in + list(list_vendors())))
    lines: list[str] = []

    for v in all_vendors:
        try:
            profile = get_profile(v)
        except ValueError:
            continue
        if not profile.default_credentials:
            continue
        print(f"{profile.name} defaults:")
        for user, pw in profile.default_credentials:
            display_pw = pw if pw else "(empty)"
            print(f"  {user}:{display_pw}")
            if args.export:
                lines.append(f"{user}:{pw}")
        print()

    if args.export:
        out_path = Path(args.export)
        # Deduplicate while preserving sort order.
        seen = set()
        unique = []
        for line in lines:
            if line not in seen:
                seen.add(line)
                unique.append(line)
        unique.sort()
        out_path.write_text(
            "# Auto-generated curated credential list from vendor default catalogs.\n"
            "# Review and edit before use; remove entries not relevant to your scope.\n"
            "# Format: username:password (one per line)\n"
            "\n" + "\n".join(unique) + "\n",
            encoding="utf-8",
        )
        print(f"Exported {len(unique)} credentials to {out_path}")
        print("Review the file before using it with --credential-list.")
    return 0


def cmd_serve(args: argparse.Namespace, config: PlatformConfig, scope: Scope) -> int:
    from .api import APIServer
    from .api_tokens import load_token_store

    print_banner()
    try:
        tokens = load_token_store(args.api_tokens)
    except FileNotFoundError:
        print(f"ERROR: API tokens file not found: {args.api_tokens}\n"
              f"Create one from config/api-tokens.example.yaml and chmod 600.",
              file=sys.stderr)
        return 1
    if tokens.empty:
        print(f"ERROR: no API tokens configured in {args.api_tokens}.\n"
              f"Add at least one token entry.", file=sys.stderr)
        return 2

    log.info("Starting API server: host=%s port=%d writes=%s tokens=%d",
             args.host, args.port, args.enable_api_writes, len(tokens))
    if not args.enable_api_writes:
        log.info("API writes are DISABLED. POST endpoints will return 403. "
                 "Pass --enable-api-writes to allow triggering runs.")
    if args.host not in ("127.0.0.1", "localhost"):
        log.warning("Binding to non-loopback address %s. Ensure this is a trusted "
                    "management network. Do NOT expose this API publicly without TLS.",
                    args.host)

    server = APIServer(
        config=config,
        scope=scope,
        tokens=tokens,
        host=args.host,
        port=args.port,
        enable_writes=args.enable_api_writes,
    )
    server.serve_forever()
    return 0


def cmd_run_scheduled(args: argparse.Namespace, config: PlatformConfig, scope: Scope) -> int:
    """Cron-like scheduled scan runner with maintenance-window awareness."""
    print_banner()
    try:
        schedule = load_schedule(args.schedule)
    except ScheduleError as e:
        print(f"ERROR: invalid schedule: {e}", file=sys.stderr)
        return 1

    runner = ScheduledRunner(schedule, config, scope, role=args.role)

    if args.list:
        from .models import utcnow
        upcoming = plan(schedule, config, utcnow().astimezone(), count=args.list)
        print(f"Schedule: {args.schedule} ({len(schedule.jobs)} job(s))")
        print(f"Maintenance window required: {schedule.maintenance_window_required}")
        print("\nUpcoming fire times:")
        for job, when, reason in upcoming:
            print(f"  {when.strftime('%Y-%m-%d %H:%M:%S')}  {job.name:<20} ({job.command})  [{reason}]")
        return 0

    if args.once:
        log.info("Running %d scheduled job(s) once.", len(schedule.jobs))
        results = runner.run_once()
        failed = 0
        for r in results:
            status = r.get("status")
            if status == "error":
                failed += 1
                print(f"  [{status}] {r.get('job')}: {r.get('error')}")
            else:
                print(f"  [{status}] {r.get('job')} ({r.get('command')}): "
                      f"{r.get('findings', 0)} findings, {r.get('assets_processed', 0)} assets")
        return 1 if failed else 0

    log.info("Starting scheduled-scan runner: %d job(s), role=%s, "
             "maintenance_window_required=%s",
             len(schedule.jobs), args.role, schedule.maintenance_window_required)
    results = runner.run_forever(max_iterations=args.max_iterations)
    log.info("Scheduled runner finished: %d run(s).", len(results))
    return 0


def cmd_resolve_secret(args: argparse.Namespace, config: PlatformConfig, scope: Scope) -> int:
    """Resolve a secret reference (env:/vault:/file:) for debugging.

    Prints 'RESOLVED' (length only) on success; never prints the value.
    Exits non-zero on resolution failure. Useful for validating vault/env
    wiring before a real run.
    """
    provider = _secret_provider(config)
    ref = args.reference
    try:
        value = resolve_secret(ref, provider)
    except SecretError as e:
        print(f"RESOLUTION FAILED: {e}", file=sys.stderr)
        return 1
    # Never print the resolved value; only confirm + length.
    print(f"RESOLVED via {getattr(provider, 'names', ['plaintext'])}: "
          f"{len(value)} character(s)")
    return 0


def cmd_list_vulns(args: argparse.Namespace, config: PlatformConfig, scope: Scope) -> int:
    """List the vulnerability catalog, optionally filtered by vendor.

    Shows catalog entries (CVE ID, vendor, affected versions, severity).
    With --check-version, shows which entries match a specific firmware version.
    """
    from .vuln_feed import load_vuln_feed

    if args.catalog:
        feed = load_vuln_feed(args.catalog)
        catalog_path = args.catalog
    elif config.vuln_catalog_path:
        feed = config.vuln_feed
        catalog_path = config.vuln_catalog_path
    else:
        print("No vulnerability catalog configured. Set vulnerability_feed.catalog_path "
              "in config or pass --catalog.", file=sys.stderr)
        return 1
    if feed.empty:
        print(f"Vulnerability catalog is empty or not found: {catalog_path}", file=sys.stderr)
        return 1
    print(f"Vulnerability catalog: {catalog_path}")
    if feed.catalog_version:
        print(f"Catalog version: {feed.catalog_version}")
    print(f"Entries: {len(feed.entries)}")
    print()
    vendor_filter = (args.vendor or "").lower()
    entries = [e for e in feed.entries
               if not vendor_filter or e.vendor.lower() == vendor_filter]
    if not entries:
        print(f"No entries for vendor '{args.vendor}'.")
        return 0
    for e in sorted(entries, key=lambda x: (x.vendor, x.id)):
        sev = e.severity.value.upper()
        fix = f" (fixed in {e.fix_version})" if e.fix_version else ""
        print(f"  [{sev:8}] {e.id:16} {e.vendor:10} "
              f"affected: {e.affected_versions!s:20}{fix}")
        print(f"            {e.title}")
    if args.check_version:
        print()
        matches = feed.match(args.vendor or entries[0].vendor, args.check_version)
        if matches:
            print(f"Matching {args.check_version}:")
            for m in matches:
                print(f"  {m.id}: {m.title}")
        else:
            print(f"No catalog entries match version {args.check_version}.")
    return 0



def cmd_validate_config(args: argparse.Namespace, config: PlatformConfig, scope: Scope) -> int:
    """Validate configuration and scope files."""
    config_issues = validate_config(args.config_file)
    scope_issues = validate_scope(args.scope_file)
    
    all_issues = config_issues + scope_issues
    
    if not all_issues:
        print("Configuration valid.")
        return 0
    
    errors = [i for i in all_issues if i.startswith("error:")]
    warnings = [i for i in all_issues if i.startswith("warning:")]
    infos = [i for i in all_issues if i.startswith("info:")]
    
    if errors:
        print(f"\nErrors ({len(errors)}):")
        for e in errors:
            print(f"  {e}")
    
    if warnings:
        print(f"\nWarnings ({len(warnings)}):")
        for w in warnings:
            print(f"  {w}")
    
    if infos:
        print(f"\nInfo ({len(infos)}):")
        for i in infos:
            print(f"  {i}")
    
    if errors:
        return 1
    return 0

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="darkbrute", description="DarkBrute")
    p.add_argument("--version", action="version", version=f"darkbrute {__version__}")
    p.add_argument("--config", default="config/config.yaml", help="Platform config YAML")
    p.add_argument("--scope", default=None, help="Authorization scope YAML (required for most commands; not needed for 'gui')")
    p.add_argument("--role", default="auditor",
                   help="Operator role: viewer|auditor|approver (default: auditor)")
    p.add_argument("-v", "--verbose", action="store_true")
    sub = p.add_subparsers(dest="command", required=True)

    a = sub.add_parser("audit-config", help="Static config inspection (PRIMARY, no logins)")
    a.add_argument("--inventory", required=True, help="Asset inventory (YAML or CSV)")
    a.add_argument("--management-creds", help="Management credentials YAML for live API config fetch")
    a.add_argument("--resume", action="store_true", help="Resume from checkpoint")
    a.add_argument("--fresh", action="store_true", help="Reset checkpoint before running")
    a.add_argument("--checkpoint-file", default="checkpoints/inspection.json")
    a.set_defaults(func=cmd_audit_config)

    v = sub.add_parser("validate-credentials", help="Optional bounded live login check")
    v.add_argument("--inventory", required=True, help="Asset inventory (YAML or CSV)")
    v.add_argument("--credential-list", required=True, help="Curated username:password list")
    v.add_argument("--management-creds", help="Management credentials YAML (for live fetch; not used for validation)")
    v.add_argument("--enable-credential-validation", action="store_true",
                   help="Opt in to the optional credential-validation module")
    v.add_argument("--i-am-authorized", action="store_true",
                   help="Confirm you own/are authorized to assess every target in scope")
    v.add_argument("--max-attempts-per-host", type=int, default=3,
                   help="Per-host attempt cap (default 3, low to avoid lockouts)")
    v.add_argument("--min-interval-seconds", type=float, default=5.0,
                   help="Cooperative per-host min interval (protects devices)")
    v.add_argument("--dry-run", action="store_true",
                   help="Log what would happen; perform NO live login attempts")
    v.add_argument("--outside-maintenance-window", action="store_true",
                   help="Run outside the configured maintenance window")
    v.add_argument("--resume", action="store_true", help="Resume from checkpoint")
    v.add_argument("--checkpoint-file", default="checkpoints/validation.json")
    v.set_defaults(func=cmd_validate_credentials)

    r = sub.add_parser("report", help="Re-render reports from a prior JSON result")
    r.add_argument("--result-file", required=True, help="Prior darkbrute-report-*.json")
    r.add_argument("--formats", help="Comma-separated: json,html,executive")
    r.add_argument("--out-dir", help="Output directory (default: config report_out_dir)")
    r.set_defaults(func=cmd_report)

    e = sub.add_parser("export-audit", help="Export audit log for SIEM (cef|jsonl)")
    e.add_argument("--format", choices=["cef", "jsonl"], default="cef")
    e.add_argument("--out", help="Output file (default: reports/audit-export.<fmt>)")
    e.set_defaults(func=cmd_export_audit)

    w = sub.add_parser("check-window", help="Show whether now is in the maintenance window")
    w.set_defaults(func=cmd_check_window)

    lp = sub.add_parser("list-plugins", help="List registered vendors and protocols")
    lp.set_defaults(func=cmd_list_plugins)

    s = sub.add_parser("serve", help="Start the HTTP API (read-mostly, Bearer-token RBAC)")
    s.add_argument("--api-tokens", default="config/api-tokens.yaml",
                   help="API token → role mapping YAML")
    s.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    s.add_argument("--port", type=int, default=8080, help="Listen port (default: 8080)")
    s.add_argument("--enable-api-writes", action="store_true",
                   help="Allow POST endpoints (inspection + validation). Off by default.")
    s.set_defaults(func=cmd_serve)

    sc = sub.add_parser("run-scheduled",
                        help="Cron-like scheduled scans with maintenance-window awareness")
    sc.add_argument("--schedule", required=True,
                    help="Schedule YAML (jobs + cadence + maintenance-window policy)")
    sc.add_argument("--once", action="store_true",
                    help="Run every job once immediately and exit (external-cron mode)")
    sc.add_argument("--list", type=int, metavar="N", default=0,
                    help="Show the next N upcoming fire times and exit (planning mode)")
    sc.add_argument("--max-iterations", type=int, default=None,
                    help="Stop after N step iterations (testing; default: run forever)")
    sc.set_defaults(func=cmd_run_scheduled)

    rs = sub.add_parser("resolve-secret",
                        help="Resolve a secret reference (env:/vault:/file:) for debugging")
    rs.add_argument("reference", help="Reference to resolve, e.g. env:MY_VAR or vault:path#field")
    rs.set_defaults(func=cmd_resolve_secret)

    lv = sub.add_parser("list-vulns",
                        help="List the firmware vulnerability catalog")
    lv.add_argument("--catalog", help="Catalog YAML (default: config vulnerability_feed.catalog_path)")
    lv.add_argument("--vendor", help="Filter by vendor name")
    lv.add_argument("--check-version", metavar="VER",
                    help="Show which entries match a specific firmware version")
    lv.set_defaults(func=cmd_list_vulns)

    ld = sub.add_parser("list-defaults",
                        help="List vendor default credentials (and optionally export)")
    ld.add_argument("--export", metavar="FILE",
                    help="Write a curated-credentials.txt file (username:password format)")
    ld.set_defaults(func=cmd_list_defaults)

    # --- Findings database commands ---

    fnd = sub.add_parser("find", help="Query findings from the database")
    fnd.add_argument("--asset", help="Filter by asset_id")
    fnd.add_argument("--vendor", help="Filter by vendor")
    fnd.add_argument("--severity", help="Filter by severity (critical/high/medium/low/info)")
    fnd.add_argument("--category", help="Filter by category")
    fnd.add_argument("--days", type=int, help="Only findings from last N days")
    fnd.add_argument("--limit", type=int, default=100, help="Max findings to show")
    fnd.add_argument("--duplicates", action="store_true", help="Show persistent findings")
    fnd.add_argument("--db", default="darkbrute-data.db", help="Database file path")
    fnd.set_defaults(func=cmd_find)

    trd = sub.add_parser("trend", help="Show findings trend over time")
    trd.add_argument("--vendor", help="Filter by vendor")
    trd.add_argument("--category", help="Filter by category")
    trd.add_argument("--days", type=int, default=30, help="Number of days")
    trd.add_argument("--db", default="darkbrute-data.db", help="Database file path")
    trd.set_defaults(func=cmd_trend)

    ast = sub.add_parser("assets", help="List tracked assets from the database")
    ast.add_argument("--vendor", help="Filter by vendor")
    ast.add_argument("--last-seen", type=int, help="Assets seen in last N days")
    ast.add_argument("--db", default="darkbrute-data.db", help="Database file path")
    ast.set_defaults(func=cmd_assets)

    # --- Network discovery command ---

    dsc = sub.add_parser("discover", help="Discover in-scope assets via ARP/SNMP/ONVIF")
    dsc.add_argument("--subnet", default="10.0.0.0/24", help="CIDR subnet to scan")
    dsc.add_argument("--dry-run", action="store_true", help="Dry run mode")
    dsc.set_defaults(func=cmd_discover)

    # --- Full bruteforcing command ---

    btf = sub.add_parser("brute", help="Full credential bruteforcing for all vendors")
    btf.add_argument("--mode", default="full", choices=["default", "full", "targeted"],
                     help="Bruteforce mode")
    btf.add_argument("--inventory", default="config/assets.yaml", help="Inventory file")
    btf.add_argument("--credential-list", default=None, help="Credential list file")
    btf.add_argument("--vendors", default=None, help="Comma-separated vendors")
    btf.add_argument("--per-host-max", type=int, default=50, help="Max attempts per host")
    btf.add_argument("--per-host-interval", type=float, default=1.0, help="Min interval per host (sec)")
    btf.add_argument("--global-rate", type=float, default=10.0, help="Global rate limit (req/sec)")
    btf.add_argument("--concurrency", type=int, default=8, help="Max concurrency")
    btf.add_argument("--dry-run", action="store_true", help="Dry run mode")
    btf.add_argument("--db", default="darkbrute-data.db", help="Database file path")
    # Evasion arguments
    btf.add_argument("--jitter", type=float, default=0.5, help="Rate limit jitter fraction (0.0-1.0)")
    btf.add_argument("--max-lockout-failures", type=int, default=5, help="Failures before lockout")
    btf.add_argument("--lockout-duration", type=float, default=10.0, help="Lockout duration (sec)")
    btf.add_argument("--no-ua-randomization", action="store_true", help="Disable User-Agent randomization")
    # Proxy arguments
    btf.add_argument("--enable-proxy", action="store_true", help="Enable proxy mode for lockout bypass")
    btf.add_argument("--proxy-sources", type=int, default=3, help="Number of proxy sources")
    btf.set_defaults(func=cmd_bruteforce)

    # --- Database export command ---

    exp = sub.add_parser("export-db", help="Export findings database to JSON")
    exp.add_argument("--out", default="darkbrute-export.json", help="Output file path")
    exp.add_argument("--db", default="darkbrute-data.db", help="Database file path")
    exp.set_defaults(func=cmd_export_db)

    # --- Proxy Manager GUI ---

    g = sub.add_parser("gui", help="Start the browser Proxy Manager GUI (sources, file, live pool, request routing)")
    g.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    g.add_argument("--port", type=int, default=8081, help="Listen port (default: 8081)")
    g.add_argument("--html-dir", default="gui", help="Directory containing index.html/static")
    g.add_argument("--sources", default="config/proxy_sources.json", help="Proxy sources JSON")
    g.add_argument("--proxies-file", default="config/proxies.txt", help="Proxy list text file")
    g.add_argument("--pool-path", default="config/proxy_pool.json", help="Live proxy pool JSON")
    g.set_defaults(func=cmd_gui)

    
    vc = sub.add_parser("validate-config",
                        help="Validate platform configuration and scope files")
    vc.add_argument("--config-file", default="config/config.yaml",
                    help="Configuration YAML file")
    vc.add_argument("--scope-file", default=None,
                    help="Scope YAML file (default: same as --scope)")
    vc.set_defaults(func=cmd_validate_config)

    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    # Use structured logging with file + console handlers.
    from .logging_config import setup_logging
    setup_logging(
        level="DEBUG" if args.verbose else "INFO",
        log_file="logs/darkbrute.log",
        verbose=args.verbose,
    )
    # The GUI manages its own proxy state and does not need a scope/config.
    if getattr(args, "command", None) == "gui":
        return cmd_gui(args)
    # Every other command requires a scope.
    if not args.scope:
        print("error: the following arguments are required: --scope", file=sys.stderr)
        return 2
    config = load_platform_config(args.config)
    scope = load_scope(args.scope)
    try:
        return args.func(args, config, scope)
    except AuthorizationError as e:
        print(f"AUTHORIZATION ERROR: {e}", file=sys.stderr)
        return 2
    except RBACError as e:
        print(f"RBAC ERROR: {e}", file=sys.stderr)
        return 2
    except ScheduleError as e:
        print(f"SCHEDULE ERROR: {e}", file=sys.stderr)
        return 2
    except SecretError as e:
        print(f"SECRET ERROR: {e}", file=sys.stderr)
        return 2
    except FileNotFoundError as e:
        print(f"FILE NOT FOUND: {e}", file=sys.stderr)
        return 1


# --- New CLI command functions ---

def cmd_find(args: argparse.Namespace, config: PlatformConfig, scope: Scope) -> int:
    """Query findings from the database."""
    from .db import cmd_find as _cmd_find
    _cmd_find(
        db_path=getattr(args, "db", "darkbrute-data.db"),
        asset_id=getattr(args, "asset", None),
        vendor=getattr(args, "vendor", None),
        severity=getattr(args, "severity", None),
        category=getattr(args, "category", None),
        days=getattr(args, "days", None),
        limit=getattr(args, "limit", 100),
        duplicates=getattr(args, "duplicates", False),
    )
    return 0


def cmd_trend(args: argparse.Namespace, config: PlatformConfig, scope: Scope) -> int:
    """Show findings trend over time."""
    from .db import cmd_trend as _cmd_trend
    _cmd_trend(
        db_path=getattr(args, "db", "darkbrute-data.db"),
        vendor=getattr(args, "vendor", None),
        category=getattr(args, "category", None),
        days=getattr(args, "days", 30),
    )
    return 0


def cmd_assets(args: argparse.Namespace, config: PlatformConfig, scope: Scope) -> int:
    """List tracked assets from the database."""
    from .db import cmd_assets as _cmd_assets
    _cmd_assets(
        db_path=getattr(args, "db", "darkbrute-data.db"),
        vendor=getattr(args, "vendor", None),
    )
    return 0


def cmd_discover(args: argparse.Namespace, config: PlatformConfig, scope: Scope) -> int:
    """Discover in-scope assets via ARP/SNMP/ONVIF."""
    from .discovery import cmd_discover as _cmd_discover
    return _cmd_discover(args)


def cmd_bruteforce(args: argparse.Namespace, config: PlatformConfig, scope: Scope) -> int:
    """Full credential bruteforcing for all vendors."""
    return __import__("darkbrute.bruteforcer", fromlist=["cmd_bruteforce"]).cmd_bruteforce(
        args, config, scope
    )


def cmd_export_db(args: argparse.Namespace, config: PlatformConfig, scope: Scope) -> int:
    """Export findings database to JSON."""
    from .db import FindingsDB

    db_path = getattr(args, "db", "darkbrute-data.db")
    output = getattr(args, "out", "darkbrute-export.json")

    db = FindingsDB(db_path)
    db.connect()
    try:
        path = db.export_json(output)
        print(f"Exported findings database to {path}")
    finally:
        db.close()

    return 0


def cmd_gui(args: argparse.Namespace, config: PlatformConfig | None = None,
            scope: Scope | None = None) -> int:
    """Start the browser Proxy Manager GUI.

    The GUI does not require a scope/config because it only manages the proxy
    infrastructure (sources, file, live pool, request routing).
    """
    # Ensure logging is set up before starting the GUI (which may run
    # the bruteforcer in the background and produce many log messages).
    from .logging_config import setup_logging
    setup_logging(
        level="DEBUG" if args.verbose else "INFO",
        log_file="logs/darkbrute.log",
        verbose=args.verbose,
    )
    from .gui import create_and_run_gui

    create_and_run_gui(
        host=getattr(args, "host", "127.0.0.1"),
        port=getattr(args, "port", 8081),
        html_dir=getattr(args, "html_dir", "gui"),
        sources_path=getattr(args, "sources", "config/proxy_sources.json"),
        proxies_file=getattr(args, "proxies_file", "config/proxies.txt"),
        pool_path=getattr(args, "pool_path", "config/proxy_pool.json"),
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
