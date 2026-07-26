"""Read-mostly HTTP API for DarkBrute (FastAPI).

Built on FastAPI. Provides:
- Read-only endpoints (viewer+): reports, audit, findings, assets, window,
  plugins, scope.
- Trigger endpoints (auditor+): run inspection.
- Destructive endpoint (approver only): run credential validation (with all
  the same safeguards as the CLI: flags, scope, maintenance window, audit).

Authorization: Bearer token → role (from TokenStore). Every action is
audit-logged. The server refuses all POST requests unless started with
--enable-api-writes (defense-in-depth).

This is an INTERNAL API — bind to 127.0.0.1 or a trusted management
network. Do not expose publicly without a reverse proxy with TLS.
"""
from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path
from typing import Callable, Optional

import uvicorn
from fastapi import FastAPI, Depends, HTTPException, Request, Security
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from prometheus_client import make_asgi_app

from . import __version__
from .api_tokens import TokenStore
from .audit import AuditLog, export_audit
from .authorization import AuthorizationError, authorize_assets, enforce_maintenance_window
from .config import PlatformConfig, Scope, load_inventory_auto
from .inspectors import ConfigInspector, run_inspection
from .management import load_management_credentials
from .models import utcnow
from .rbac import RBACError, Permission, require_permission
from .ratelimit import RateController
from .reporting import write_reports
from .scheduler import Scheduler
from .validators import CredentialValidator, ValidationOptions, load_credential_list, run_validation

log = logging.getLogger("darkbrute.api")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _report_dir(app_state) -> Path:
    return Path(app_state.config.report_out_dir)

def _audit(app_state, actor: str) -> AuditLog:
    return AuditLog(_report_dir(app_state) / "audit.log", actor=actor)

def _make_runtime(app_state):
    rate = RateController(
        app_state.config.rate_limit.global_per_second,
        app_state.config.rate_limit.per_host_min_interval_seconds,
    )
    return Scheduler(app_state.config, rate), rate

def _secret_provider(app_state):
    from .secrets import build_secret_provider
    provider = build_secret_provider(app_state.config.secrets)
    return provider if len(provider) else None


# ---------------------------------------------------------------------------
# Auth Dependencies
# ---------------------------------------------------------------------------
security = HTTPBearer()

def get_role(request: Request, creds: HTTPAuthorizationCredentials = Security(security)):
    token = creds.credentials
    app_state = request.app.state
    role = app_state.tokens.lookup(token)
    if role is None:
        raise HTTPException(status_code=401, detail="invalid or unknown token")
    return role

def require_role(permission: Optional[Permission] = None):
    def checker(request: Request, role: str = Depends(get_role)):
        if permission is not None:
            try:
                require_permission(role, permission)
            except RBACError:
                raise HTTPException(status_code=403, detail=f"role '{role}' lacks permission {permission.name}")
        return role
    return checker

def check_writes(request: Request):
    if not request.app.state.enable_writes:
        raise HTTPException(status_code=403, detail="API writes disabled; start server with --enable-api-writes")


# ---------------------------------------------------------------------------
# Application Factory
# ---------------------------------------------------------------------------

def create_app(config: PlatformConfig, scope: Scope, tokens: TokenStore, enable_writes: bool) -> FastAPI:
    app = FastAPI(title="DarkBrute API", version=__version__)
    app.state.config = config
    app.state.scope = scope
    app.state.tokens = tokens
    app.state.enable_writes = enable_writes

    # Mount Prometheus metrics
    metrics_app = make_asgi_app()
    app.mount("/metrics", metrics_app)

    @app.get("/api/v1/health")
    async def health():
        return {"status": "ok", "version": __version__}

    @app.get("/api/v1/")
    async def api_info():
        return {
            "name": "DarkBrute",
            "version": __version__,
            "scope": app.state.scope.name,
            "writes_enabled": app.state.enable_writes,
            "endpoints": [
                "GET  /api/v1/health",
                "GET  /api/v1/scope",
                "GET  /api/v1/reports",
                "GET  /api/v1/reports/{filename}",
                "GET  /api/v1/audit[?format=cef|jsonl]",
                "GET  /api/v1/findings",
                "GET  /api/v1/assets?inventory=<path>",
                "GET  /api/v1/window",
                "GET  /api/v1/plugins",
                "POST /api/v1/runs/inspection  (auditor+)",
                "POST /api/v1/runs/validation   (approver only)",
            ],
        }

    @app.get("/api/v1/scope", dependencies=[Depends(require_role(Permission.VIEW))])
    async def get_scope():
        scope = app.state.scope
        return {
            "name": scope.name,
            "owner": scope.owner,
            "vendors": scope.vendors,
            "allowlist": scope.allowlist,
        }

    @app.get("/api/v1/reports", dependencies=[Depends(require_role(Permission.VIEW))])
    async def list_reports():
        p = _report_dir(app.state)
        reports = []
        if p.exists():
            for f in sorted(p.glob("darkbrute-report-*.json"), reverse=True):
                reports.append({"filename": f.name, "size": f.stat().st_size})
        return {"reports": reports, "count": len(reports)}

    @app.get("/api/v1/reports/{filename}", dependencies=[Depends(require_role(Permission.VIEW))])
    async def get_report(filename: str):
        if "/" in filename or "\\" in filename or ".." in filename:
            raise HTTPException(400, "invalid filename")
        p = _report_dir(app.state) / filename
        if not p.exists() or not filename.startswith("darkbrute-report-") or not filename.endswith(".json"):
            raise HTTPException(404, "report not found")
        return json.loads(p.read_text(encoding="utf-8"))

    @app.get("/api/v1/audit", dependencies=[Depends(require_role(Permission.VIEW))])
    async def get_audit(role: str = Depends(get_role), format: Optional[str] = None):
        audit_log = _audit(app.state, f"api:{role}")
        events = audit_log.read_all()
        if format:
            if format not in ("cef", "jsonl"):
                raise HTTPException(400, "format must be 'cef' or 'jsonl'")
            return {"format": format, "count": len(events), "data": export_audit(events, format)}
        return {"events": events, "count": len(events)}

    @app.get("/api/v1/findings", dependencies=[Depends(require_role(Permission.VIEW))])
    async def get_findings():
        p = _report_dir(app.state)
        reports = sorted(p.glob("darkbrute-report-*.json"), reverse=True) if p.exists() else []
        if not reports:
            return {"findings": [], "count": 0, "source": None}
        data = json.loads(reports[0].read_text(encoding="utf-8"))
        return {
            "findings": data.get("findings", []),
            "count": len(data.get("findings", [])),
            "severity_counts": data.get("severity_counts", {}),
            "source": reports[0].name,
            "mode": data.get("mode"),
        }

    @app.get("/api/v1/assets", dependencies=[Depends(require_role(Permission.VIEW))])
    async def get_assets(inventory: Optional[str] = None):
        if not inventory:
            raise HTTPException(400, "missing ?inventory=<path> query parameter")
        try:
            assets = load_inventory_auto(inventory)
        except FileNotFoundError:
            raise HTTPException(404, f"inventory not found: {inventory}")
        authorized, rejected = authorize_assets(assets, app.state.scope)
        return {
            "inventory": inventory,
            "total": len(assets),
            "authorized": len(authorized),
            "rejected": len(rejected),
            "rejected_ids": [a.id for a in rejected],
            "assets": [
                {"id": a.id, "host": a.host, "vendor": a.vendor, "protocol": a.protocol, "port": a.port}
                for a in authorized
            ],
        }

    @app.get("/api/v1/window", dependencies=[Depends(require_role(Permission.VIEW))])
    async def get_window():
        from .authorization import in_maintenance_window
        mw = app.state.config.maintenance_window
        now = utcnow().astimezone()
        if not mw.enabled:
            return {"enabled": False, "inside": True, "detail": "maintenance windows disabled"}
        inside = in_maintenance_window(mw.start, mw.end, now)
        return {
            "enabled": True,
            "start": mw.start,
            "end": mw.end,
            "current_time": now.strftime("%H:%M"),
            "inside": inside,
        }

    @app.get("/api/v1/plugins", dependencies=[Depends(require_role(Permission.VIEW))])
    async def get_plugins():
        from .plugins import list_protocols, list_vendors
        return {
            "vendors": list_vendors(),
            "protocols": list_protocols(),
            "builtin_vendors": ["mikrotik", "huawei", "hikvision", "dahua"],
            "builtin_protocols": ["snapshot", "ssh", "http_digest", "routeros", "onvif"],
        }

    @app.post("/api/v1/runs/inspection", dependencies=[Depends(require_role(Permission.RUN_INSPECTION)), Depends(check_writes)])
    async def run_inspection_api(request: Request, role: str = Depends(get_role)):
        try:
            body = await request.json()
        except json.JSONDecodeError:
            body = {}
            
        inventory = body.get("inventory")
        if not inventory:
            raise HTTPException(400, "missing 'inventory' in body")
        mgmt_path = body.get("management_creds")
        resume = body.get("resume", False)
        checkpoint_file = body.get("checkpoint_file")

        try:
            assets = load_inventory_auto(inventory)
        except FileNotFoundError:
            raise HTTPException(404, f"inventory not found: {inventory}")
        authorized, rejected = authorize_assets(assets, app.state.scope)
        if rejected:
            log.warning("API: refusing %d out-of-scope assets", len(rejected))

        audit_log = _audit(app.state, f"api:{role}")
        mgmt_store = load_management_credentials(
            mgmt_path, secret_provider=_secret_provider(app.state)
        ) if mgmt_path else None
        inspector = ConfigInspector(audit_log, mgmt_store=mgmt_store, vuln_feed=app.state.config.vuln_feed)
        scheduler, rate = _make_runtime(app.state)

        checkpoint = None
        if resume and checkpoint_file:
            from .checkpoint import Checkpoint
            checkpoint = Checkpoint(checkpoint_file)

        result = await run_inspection(authorized, inspector, scheduler, rate, checkpoint)
        written = write_reports(result, app.state.config.report_out_dir, app.state.config.report_formats, app.state.scope.name)
        return {
            "mode": result.mode,
            "assets_processed": result.assets_processed,
            "assets_failed": result.assets_failed,
            "findings": len(result.findings),
            "severity_counts": result.severity_counts(),
            "reports": written,
            "notes": result.notes,
        }

    @app.post("/api/v1/runs/validation", dependencies=[Depends(require_role(Permission.RUN_CREDENTIAL_VALIDATION)), Depends(check_writes)])
    async def run_validation_api(request: Request, role: str = Depends(get_role)):
        try:
            body = await request.json()
        except json.JSONDecodeError:
            body = {}
            
        enable = body.get("enable", False)
        i_am_authorized = body.get("i_am_authorized", False)
        if not enable:
            raise HTTPException(403, "credential validation requires 'enable': true in body")
        if not i_am_authorized:
            raise HTTPException(403, "credential validation requires 'i_am_authorized': true in body")

        inventory = body.get("inventory")
        if not inventory:
            raise HTTPException(400, "missing 'inventory' in body")
        credential_list = body.get("credential_list")
        if not credential_list:
            raise HTTPException(400, "missing 'credential_list' in body")

        dry_run = body.get("dry_run", False)
        max_attempts = int(body.get("max_attempts_per_host", app.state.config.cv_max_attempts_per_host))
        min_interval = float(body.get("min_interval_seconds", app.state.config.cv_min_interval_seconds))
        outside_window = body.get("outside_maintenance_window", False)

        allowed, reason = enforce_maintenance_window(
            enabled=app.state.config.maintenance_window.enabled,
            start=app.state.config.maintenance_window.start,
            end=app.state.config.maintenance_window.end,
            outside_acknowledged=outside_window,
        )
        if not allowed:
            raise HTTPException(403, f"blocked: {reason}")

        try:
            assets = load_inventory_auto(inventory)
        except FileNotFoundError:
            raise HTTPException(404, f"inventory not found: {inventory}")
        
        try:
            authorized, rejected = authorize_assets(assets, app.state.scope)
        except AuthorizationError as e:
            raise HTTPException(403, str(e))
            
        if rejected:
            log.warning("API: refusing %d out-of-scope assets", len(rejected))

        try:
            creds = load_credential_list(
                credential_list, secret_provider=_secret_provider(app.state)
            )
        except FileNotFoundError:
            raise HTTPException(404, f"credential list not found: {credential_list}")
        except ValueError as e:
            raise HTTPException(400, str(e))

        log.info("API: credential validation: %d creds, cap=%d, dry_run=%s", len(creds), max_attempts, dry_run)

        options = ValidationOptions(
            enable=True,
            i_am_authorized=True,
            scope=app.state.scope,
            max_attempts_per_host=max_attempts,
            min_interval_seconds=min_interval,
            dry_run=dry_run,
            outside_maintenance_window=outside_window,
        )

        audit_log = _audit(app.state, f"api:{role}")
        validator = CredentialValidator(app.state.config, options, audit_log)
        scheduler, rate = _make_runtime(app.state)
        result = await run_validation(authorized, creds, validator, scheduler, rate)
        written = write_reports(result, app.state.config.report_out_dir, app.state.config.report_formats, app.state.scope.name)
        return {
            "mode": result.mode,
            "assets_processed": result.assets_processed,
            "assets_failed": result.assets_failed,
            "findings": len(result.findings),
            "severity_counts": result.severity_counts(),
            "reports": written,
            "notes": result.notes,
        }

    return app

class APIServer:
    """HTTP API server running uvicorn internally."""

    def __init__(
        self,
        config: PlatformConfig,
        scope: Scope,
        tokens: TokenStore,
        host: str = "127.0.0.1",
        port: int = 8080,
        enable_writes: bool = False,
    ) -> None:
        self.config = config
        self.scope = scope
        self.tokens = tokens
        self.host = host
        self.port = port
        self.enable_writes = enable_writes
        self.app = create_app(config, scope, tokens, enable_writes)

    def serve_forever(self) -> None:
        log.info("DarkBrute API listening on %s:%d (writes=%s)", self.host, self.port, self.enable_writes)
        log.info("Scope: %s | Tokens: %d (%s)", self.scope.name, len(self.tokens), ", ".join(self.tokens.roles()))
        try:
            uvicorn.run(self.app, host=self.host, port=self.port, log_level="info")
        except KeyboardInterrupt:
            log.info("Shutting down API server...")
