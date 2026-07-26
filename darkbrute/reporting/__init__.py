"""Reporting subsystem: JSON, HTML, and executive summary with risk prioritization."""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from ..models import Finding, RunResult, Severity, severity_rank


def prioritize(findings: list[Finding]) -> list[Finding]:
    """Sort findings by severity (critical first), then asset/category."""
    return sorted(
        findings,
        key=lambda f: (-severity_rank(f.severity), f.asset_id, f.category),
    )


def remediation_summary(findings: list[Finding]) -> list[str]:
    """De-duplicated remediation actions, highest-severity first."""
    seen: set[str] = set()
    out: list[str] = []
    for f in prioritize(findings):
        key = f.remediation.strip().lower()
        if key and key not in seen:
            seen.add(key)
            out.append(f.remediation)
    return out


def asset_findings_count(findings: list[Finding]) -> dict[str, int]:
    """Count findings per asset."""
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.asset_id] = counts.get(f.asset_id, 0) + 1
    return counts


def category_findings(findings: list[Finding]) -> dict[str, list[Finding]]:
    """Group findings by category."""
    groups: dict[str, list[Finding]] = {}
    for f in findings:
        groups.setdefault(f.category, []).append(f)
    return groups


def risk_score(findings: list[Finding]) -> dict[str, float]:
    """Calculate risk score per asset and overall.
    
    Weights: critical=10, high=5, medium=3, low=1, info=0.5
    """
    weights = {
        Severity.CRITICAL.value: 10.0,
        Severity.HIGH.value: 5.0,
        Severity.MEDIUM.value: 3.0,
        Severity.LOW.value: 1.0,
        Severity.INFO.value: 0.5,
    }
    scores: dict[str, float] = {}
    for f in findings:
        asset = f.asset_id
        scores[asset] = scores.get(asset, 0) + weights.get(f.severity.value, 1.0)
    total = sum(scores.values())
    per_asset = {k: round(v, 1) for k, v in scores.items()}
    return {"total": round(total, 1), **per_asset}


def security_posture(risk: dict[str, float]) -> str:
    """Derive security posture string from risk score."""
    total = risk.get("total", 0)
    if total > 50:
        return "CRITICAL — immediate remediation required"
    elif total > 30:
        return "WEAK — prioritize remediation"
    elif total > 15:
        return "MODERATE — schedule remediation"
    else:
        return "ACCEPTABLE — continue monitoring"


class JSONReporter:
    def render(self, result: RunResult, scope_name: str = "") -> str:
        doc = {
            "scope": scope_name,
            "mode": result.mode,
            "started_at": result.started_at.isoformat(),
            "finished_at": (result.finished_at.isoformat() if result.finished_at else None),
            "duration_seconds": round(result.duration_seconds, 2),
            "assets_processed": result.assets_processed,
            "assets_failed": result.assets_failed,
            "severity_counts": result.severity_counts(),
            "findings": [f.to_dict() for f in prioritize(result.findings)],
            "remediation_actions": remediation_summary(result.findings),
            "notes": result.notes,
        }
        return json.dumps(doc, indent=2, sort_keys=True)


class ExecutiveReporter:
    def render(self, result: RunResult, scope_name: str = "") -> str:
        counts = result.severity_counts()
        total = len(result.findings)
        crit = counts.get(Severity.CRITICAL.value, 0)
        high = counts.get(Severity.HIGH.value, 0)
        med = counts.get(Severity.MEDIUM.value, 0)
        low = counts.get(Severity.LOW.value, 0)

        risk = risk_score(result.findings)
        posture = security_posture(risk)

        lines = [
            "EXECUTIVE SUMMARY",
            "==================",
            f"Scope:            {scope_name or '(unnamed)'}",
            f"Mode:             {result.mode}",
            f"Duration:         {result.duration_seconds:.1f}s",
            f"Assets processed: {result.assets_processed}",
            f"Assets failed:    {result.assets_failed}",
            f"Total findings:   {total}",
            f"  Critical: {crit}   High: {high}   Medium: {med}   Low: {low}",
            f"Overall risk score: {risk['total']}",
            f"Security posture: {posture}",
            "",
            "Risk by asset:",
        ]

        sorted_assets = sorted(risk.items(), key=lambda x: x[1], reverse=True)
        for asset, score in sorted_assets[:10]:
            lines.append(f"  {asset:<25} {score:>6}")

        lines.append("")
        lines.append("Top remediation actions:")
        for i, action in enumerate(remediation_summary(result.findings)[:10], 1):
            lines.append(f"  {i}. {action}")

        # Add category breakdown
        cat_groups = category_findings(result.findings)
        if cat_groups:
            lines.append("")
            lines.append("Findings by category:")
            for cat, cat_findings in sorted(cat_groups.items(), key=lambda x: len(x[1]), reverse=True):
                lines.append(f"  {cat:<30} {len(cat_findings):>4}")

        if result.notes:
            lines.append("")
            lines.append("Notes:")
            for n in result.notes:
                lines.append(f"  - {n}")

        return "\n".join(lines)


class HTMLReporter:
    """HTML report with simple SVG trend chart (no external dependencies)."""

    def _risk_chart(self, findings):
        """Generate a simple SVG bar chart of risk scores per asset."""
        risk = risk_score(findings)
        # Skip the 'total' key
        items = {k: v for k, v in risk.items() if k != "total"}
        if not items:
            return '<p style="color:#999">No asset risk data available.</p>'

        sorted_items = sorted(items.items(), key=lambda x: x[1], reverse=True)[:15]
        max_val = max(v for _, v in sorted_items) if sorted_items else 1
        bar_width = 600
        bar_height = 18
        chart_h = len(sorted_items) * (bar_height + 4) + 30
        chart_w = bar_width + 180  # room for labels

        svg_parts = [f'<svg width="{chart_w}" height="{chart_h}" xmlns="http://www.w3.org/2000/svg">']
        svg_parts.append('<style>.asset{font-size:11px;font-family:monospace}.bar{font-family:monospace}</style>')

        for i, (asset, score) in enumerate(sorted_items):
            y = 20 + i * (bar_height + 4)
            pct = min(score / max_val * bar_width, bar_width) if max_val > 0 else 0
            color = "#f8d7da" if score > 8 else "#fff3cd" if score > 4 else "#d1e7dd"
            svg_parts.append(
                f'<text x="2" y="{y + bar_height//2 + 4}" class="asset">{asset}</text>'
                f'<rect x="160" y="{y}" width="{pct}" height="{bar_height - 4}" fill="{color}" rx="2"/>'
                f'<text x="{160 + pct + 4}" y="{y + bar_height//2 + 4}" class="bar">{score}</text>'
            )
        svg_parts.append('</svg>')
        return "\n".join(svg_parts)

    TEMPLATE = """<!doctype html>
<html><head><meta charset="utf-8"><title>DarkBrute Report</title>
<style>
body{{font-family:sans-serif;margin:2em;color:#333}}
h1{{border-bottom:1px solid #e0e0e0;padding-bottom:0.5em}}
table{{border-collapse:collapse;width:100%;margin:1em 0}}
th,td{{border:1px solid #ddd;padding:8px;text-align:left}}
th{{background:#f5f5f5;font-weight:600}}
.critical{{background:#f8d7da}} .high{{background:#fff3cd}}
.medium{{background:#e2e3e5}} .low{{background:#d1e7dd}} .info{{background:#cfe2ff}}
.metrics{{display:flex;gap:1em;margin:1em 0}}
.metric{{background:#f9f9f9;padding:1em;border-radius:4px;min-width:120px;text-align:center}}
.risk-section{{margin:1em 0}}
.remediation-list{{list-style:none;padding:0}}
.remediation-list li{{padding:4px 0;border-bottom:1px solid #eee}}
</style></head><body>
<h1>DarkBrute — Report</h1>
<p>Scope: <b>{scope}</b> &middot; Mode: <b>{mode}</b></p>
<div class="metrics">
<div class="metric"><div style="font-size:1.5em">{assets_processed}</div>Assets processed</div>
<div class="metric"><div style="font-size:1.5em">{assets_failed}</div>Assets failed</div>
<div class="metric"><div style="font-size:1.5em">{total}</div>Total findings</div>
<div class="metric"><div style="font-size:1.5em">{risk_total}</div>Risk score</div>
</div>
<p>Severity counts: {sev}</p>
<h2>Findings (risk-prioritized)</h2>
<table><tr><th>Asset</th><th>Severity</th><th>Category</th><th>Finding</th><th>Remediation</th></tr>
{rows}
</table>
<div class="risk-section">
<h2>Risk by Asset</h2>
{risk_chart}
</div>
<h2>Remediation Actions</h2>
<ul class="remediation-list">{remediation}</ul>
<h2>Notes</h2><ul>{notes}</ul>
</body></html>"""

    def render(self, result, scope_name=""):
        sev = ", ".join(f"{k}={v}" for k, v in result.severity_counts().items())
        rows = []
        for f in prioritize(result.findings):
            rows.append(
                f"<tr class='{f.severity.value}'><td>{f.asset_id}</td>"
                f"<td>{f.severity.value}</td><td>{f.category}</td>"
                f"<td>{f.title}</td><td>{f.remediation}</td></tr>"
            )
        risk = risk_score(result.findings)
        chart = self._risk_chart(result.findings)
        remediation = "\n".join(f"<li>{a}</li>" for a in remediation_summary(result.findings))
        notes = "".join(f"<li>{n}</li>" for n in result.notes)
        return self.TEMPLATE.format(
            scope=scope_name or "(unnamed)",
            mode=result.mode,
            assets_processed=result.assets_processed,
            assets_failed=result.assets_failed,
            total=len(result.findings),
            sev=sev,
            risk_total=risk.get("total", "N/A"),
            rows="\n".join(rows),
            risk_chart=chart,
            remediation=remediation,
            notes=notes,
        )


def write_reports(result: RunResult, out_dir: str, formats: list[str], scope_name: str = "") -> list[str]:
    p = Path(out_dir)
    p.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    written: list[str] = []
    if "json" in formats:
        f = p / f"darkbrute-report-{ts}.json"
        f.write_text(JSONReporter().render(result, scope_name), encoding="utf-8")
        written.append(str(f))
    if "html" in formats:
        f = p / f"darkbrute-report-{ts}.html"
        f.write_text(HTMLReporter().render(result, scope_name), encoding="utf-8")
        written.append(str(f))
    if "executive" in formats or "txt" in formats:
        f = p / f"darkbrute-executive-{ts}.txt"
        f.write_text(ExecutiveReporter().render(result, scope_name), encoding="utf-8")
        written.append(str(f))
    return written
