/**
 * DarkBrute — front-end logic.
 *
 * Drives the /api/* endpoints exposed by darkbrute.gui.CSPProxyGUI:
 *  - free external proxy sources (add / delete / toggle / test)
 *  - proxy file (add / remove / clear / validate)
 *  - unified live proxy pool (refresh w/ progress, clear, remove)
 *  - request routing through the pool (with failover)
 *  - live credential bruteforcing (real-time results, rejected counter)
 *  - incremental report writing (simultaneous, not just at end)
 */
'use strict';

const API_BASE = '/api';

const state = {
    pool: [],          // live pool entries (dicts)
    sources: [],
    file: [],          // file proxy strings
    filePool: [],      // validated file entries (dicts)
    metrics: {},
    security: {},      // security metrics
    refreshing: false,
    pollTimer: null,
    // Live credentials
    liveCredentials: [],
    acceptedCount: 0,
    rejectedCount: 0,
    autoScroll: true,
    incrementalReport: true,
    currentTab: 'security', // 'security' or 'proxy'
    // NEW: bruteforce state
    brute: {
        running: false,
        state: {},
        results: [],
        pollTimer: null,
        config: {
            mode: 'full',
            concurrency: 8,
            perHostMax: 0,
            perHostInterval: 0,
            globalRate: 10.0,
            enableProxy: true,
            proxySources: 3,
            dryRun: false,
            assetsPath: 'config/assets.yaml',
            credentialsPath: 'config/curated-credentials.txt',
            vendors: '',
            incrementalReport: true,
        },
    },
};

// ---------------------------------------------------------------------------
// Page Management
// ---------------------------------------------------------------------------

function showPage(page) {
    // Update tab buttons
    document.querySelectorAll('.page-tabs .tab').forEach(tab => {
        tab.classList.remove('active');
    });
    event.target.classList.add('active');
    
    // Update page visibility
    document.querySelectorAll('.page').forEach(p => {
        p.classList.remove('active');
    });
    document.getElementById(page + 'Page').classList.add('active');
    
    state.currentTab = page;
    
    // Load data for the active page
    if (page === 'security') {
        loadSecurityData();
    } else {
        loadAllData();
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

async function api(endpoint, options = {}) {
    const opts = { headers: { 'Content-Type': 'application/json' }, ...options };
    if (opts.body && typeof opts.body !== 'string') opts.body = JSON.stringify(opts.body);
    const res = await fetch(`${API_BASE}${endpoint}`, opts);
    let data = null;
    try { data = await res.json(); } catch (_) { /* empty body */ }
    if (!res.ok) {
        const msg = (data && (data.error || data.message)) || `HTTP ${res.status}`;
        throw new Error(msg);
    }
    return data;
}

function showLoading(text = 'Working...') {
    document.getElementById('loadingText').textContent = text;
    document.getElementById('loadingOverlay').classList.add('active');
}
function hideLoading() {
    document.getElementById('loadingOverlay').classList.remove('active');
}

let _statusTimer = null;
function notify(msg, type = 'info') {
    const el = document.getElementById('statusText');
    el.textContent = msg;
    el.style.color = type === 'error' ? 'var(--danger-color)'
        : type === 'success' ? 'var(--success-color)'
        : 'var(--text-primary)';
    if (_statusTimer) clearTimeout(_statusTimer);
    _statusTimer = setTimeout(() => { el.style.color = 'var(--text-primary)'; }, 4000);
}

function esc(s) {
    return String(s ?? '').replace(/[&<>"']/g, c => ({
        '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    }[c]));
}

function protoBadge(proto) {
    const cls = proto === 'socks5' ? 'socks' : proto === 'socks4' ? 'socks' : 'http';
    return `<span class="badge ${cls}">${esc(proto)}</span>`;
}

function latencyLabel(ms) {
    if (!ms) return '';
    const s = ms < 1 ? `${(ms * 1000).toFixed(0)}ms` : `${ms.toFixed(2)}s`;
    return `<span class="latency">${s}</span>`;
}

// Render the logical request path for one attempt as a node chain:
// You ▸ [Proxy host:port (proto)] ▸ Target host:port   (or You ▸ Target direct)
function renderPath(path, proxyUsed) {
    if (!path || !path.length) {
        return `<span class="path-dots"><span class="path-node">You</span><span class="arrow">▸</span><span class="path-node target">${esc(proxyUsed || 'direct')}</span></span>`;
    }
    const nodes = path.map(n => {
        if (n.node === 'You') return `<span class="path-node you">You</span>`;
        if (n.node === 'Proxy') {
            const meta = [n.protocol, n.ip, n.port].filter(Boolean).join(':');
            const lat = n.latency ? ` <span class="latency">${n.latency}s</span>` : '';
            const note = n.note ? ` <span class="muted">(${esc(n.note)})</span>` : '';
            return `<span class="path-node proxy" title="${esc(n.address || meta)}">${esc(meta)}${lat}${note}</span>`;
        }
        // Target
        const tgt = [n.ip, n.port].filter(Boolean).join(':');
        return `<span class="path-node target" title="${esc(n.protocol||'')}">${esc(tgt)}</span>`;
    });
    return `<span class="path-dots">${nodes.join('<span class="arrow">▸</span>')}</span>`;
}

// ---------------------------------------------------------------------------
// Data loading + rendering
// ---------------------------------------------------------------------------

async function loadAllData() {
    try {
        const [status, metrics] = await Promise.all([
            api('/status'),
            api('/metrics'),
        ]);
        state.pool = status.pool?.entries || [];
        state.sources = status.sources || [];
        state.file = status.file?.proxies || [];
        state.filePool = status.file_pool?.entries || [];
        state.metrics = metrics;
        renderAll();
    } catch (e) {
        notify(`Load failed: ${e.message}`, 'error');
    }
}

async function loadSecurityData() {
    try {
        const data = await api('/security');
        state.security = data;
        renderSecurityMetrics();
        renderFindings();
        renderRiskChart();
    } catch (e) {
        console.warn('Security data load failed:', e);
    }
}

function renderAll() {
    renderMetrics();
    renderPool();
    renderSources();
    renderFile();
    renderFilePool();
    renderLiveCredentials();
}

function renderMetrics() {
    const m = state.metrics || {};
    const pool = m.pool || {};
    const src = m.sources || {};
    const file = m.file || {};
    const fp = m.file_pool || {};
    const proto = pool.by_protocol || {};
    const protoStr = Object.keys(proto).length
        ? Object.entries(proto).map(([k, v]) => `${k}:${v}`).join(' · ')
        : '—';
    document.getElementById('socksBadge').textContent = `SOCKS: ${m.socks_support ? 'on' : 'off'}`;
    document.getElementById('socksBadge').className = `badge ${m.socks_support ? 'enabled' : 'disabled'}`;

    document.getElementById('metricsGrid').innerHTML = `
        <div class="metric"><span class="metric-value">${pool.count || 0}</span><span class="metric-label">Live Proxies</span></div>
        <div class="metric"><span class="metric-value">${src.enabled || 0}/${src.total || 0}</span><span class="metric-label">Enabled Sources</span></div>
        <div class="metric"><span class="metric-value">${file.proxies || 0}</span><span class="metric-label">File Proxies</span></div>
        <div class="metric"><span class="metric-value">${fp.alive || 0}/${fp.count || 0}</span><span class="metric-label">File Validated</span></div>
        <div class="metric"><span class="metric-value">${pool.avg_latency || 0}s</span><span class="metric-label">Avg Latency</span></div>
        <div class="metric"><span class="metric-value" style="font-size:1rem">${esc(protoStr)}</span><span class="metric-label">By Protocol</span></div>
    `;
}

function renderPool() {
    const list = state.pool || [];
    document.getElementById('poolLiveBadge').textContent = `${list.length} live`;
    document.getElementById('poolMetrics').innerHTML = `
        <div class="metric small"><span class="metric-value">${list.length}</span><span class="metric-label">Active</span></div>
        <div class="metric small"><span class="metric-value">${state.metrics.pool?.by_protocol ? Object.entries(state.metrics.pool.by_protocol).map(([k,v])=>`${k}:${v}`).join(' ') : '—'}</span><span class="metric-label">Protocols</span></div>
    `;
    const el = document.getElementById('poolList');
    if (!list.length) {
        el.innerHTML = '<p class="empty-state">Pool is empty. Click <strong>Refresh Pool</strong> to fetch &amp; validate proxies.</p>';
        return;
    }
    el.innerHTML = list.map(p => `
        <div class="proxy-item">
            <span class="mono">${protoBadge(p.protocol)} ${esc(p.host)}:${esc(p.port)}</span>
            <span class="proxy-meta">${latencyLabel(p.latency)} <span class="src">${esc(p.source || '')}</span></span>
            <button class="mini danger" onclick="removeFromPool('${esc(p.address)}')">✕</button>
        </div>`).join('');
}

function renderSources() {
    const tb = document.getElementById('sourcesTable');
    const rows = state.sources || [];
    if (!rows.length) {
        tb.innerHTML = '<tr><td colspan="7" class="empty-state">No sources configured</td></tr>';
        return;
    }
    tb.innerHTML = rows.map(s => `
        <tr>
            <td><strong>${esc(s.name)}</strong><div class="src-desc">${esc(s.description || '')}</div></td>
            <td>${esc(s.type)}</td>
            <td>${protoBadge(s.protocol)}</td>
            <td><span class="status-badge ${s.enabled ? 'enabled' : 'disabled'}">${s.enabled ? 'Enabled' : 'Disabled'}</span></td>
            <td>${s.proxy_count || 0}</td>
            <td class="err" title="${esc(s.last_error || '')}">${esc((s.last_error || '').slice(0, 30))}</td>
            <td class="proxy-actions">
                <button class="mini" onclick="testSource('${esc(s.name)}')">Test</button>
                <button class="mini" onclick="toggleSource('${esc(s.name)}')">${s.enabled ? 'Disable' : 'Enable'}</button>
                <button class="mini danger" onclick="removeSource('${esc(s.name)}')">Delete</button>
            </td>
        </tr>`).join('');
}

function renderFile() {
    const list = state.file || [];
    document.getElementById('fileMetrics').innerHTML = `
        <div class="metric small"><span class="metric-value">${list.length}</span><span class="metric-label">In File</span></div>`;
    const el = document.getElementById('fileList');
    if (!list.length) {
        el.innerHTML = '<p class="empty-state">No proxies in file</p>';
        return;
    }
    el.innerHTML = list.map(p => `
        <div class="proxy-item">
            <span class="mono">${esc(p)}</span>
            <button class="mini danger" onclick="removeFromFile('${esc(p)}')">✕</button>
        </div>`).join('');
}

function renderFilePool() {
    const list = state.filePool || [];
    const alive = list.filter(e => e.alive).length;
    document.getElementById('filePoolMetrics').innerHTML = `
        <div class="metric small"><span class="metric-value">${alive}/${list.length}</span><span class="metric-label">Alive</span></div>`;
    const el = document.getElementById('filePoolList');
    if (!list.length) {
        el.innerHTML = '<p class="empty-state">File pool empty — click <strong>Validate</strong>.</p>';
        return;
    }
    el.innerHTML = list.map(e => `
        <div class="proxy-item">
            <span class="mono">${protoBadge(e.protocol)} ${esc(e.host)}:${esc(e.port)}</span>
            <span class="proxy-meta">${e.alive ? '<span class="badge enabled">alive</span>' : '<span class="badge disabled">dead</span>'} ${latencyLabel(e.latency)}</span>
        </div>`).join('');
}

function renderSecurityMetrics() {
    const sec = state.security;
    if (!sec.total_findings && !sec.critical && !sec.high) return;
    
    document.getElementById('securityMetricsGrid').innerHTML = `
        <div class="metric">
            <span class="metric-value" style="color: ${sec.critical > 0 ? 'var(--danger-color)' : 'var(--primary-color)'}">${sec.critical || 0}</span>
            <span class="metric-label">Critical</span>
        </div>
        <div class="metric">
            <span class="metric-value" style="color: ${sec.high > 0 ? 'var(--warning-color)' : 'var(--primary-color)'}">${sec.high || 0}</span>
            <span class="metric-label">High</span>
        </div>
        <div class="metric">
            <span class="metric-value">${sec.total_findings || 0}</span>
            <span class="metric-label">Total Findings</span>
        </div>
        <div class="metric">
            <span class="metric-value">${sec.risk_score || 'N/A'}</span>
            <span class="metric-label">Risk Score</span>
        </div>
        <div class="metric">
            <span class="metric-value" style="font-size: 1rem;">${sec.posture || 'N/A'}</span>
            <span class="metric-label">Posture</span>
        </div>
        <div class="metric">
            <span class="metric-value" style="color: var(--success-color);">${sec.accepted || 0}</span>
            <span class="metric-label">Accepted Creds</span>
        </div>
        <div class="metric">
            <span class="metric-value" style="color: var(--danger-color);">${sec.rejected || 0}</span>
            <span class="metric-label">Rejected Creds</span>
        </div>
    `;
}

function renderFindings() {
    const sec = state.security;
    const list = sec.findings || [];
    const el = document.getElementById('findingsList');
    
    if (!list.length) {
        el.innerHTML = '<p class="empty-state">No findings yet.</p>';
        return;
    }
    
    el.innerHTML = list.slice(0, 20).map(f => `
        <div class="proxy-item">
            <span class="mono">${esc(f.asset_id)}</span>
            <span class="proxy-meta">
                <span class="status-badge ${f.severity === 'critical' ? 'disabled' : f.severity === 'high' ? '' : 'enabled'}">${esc(f.severity)}</span>
                ${esc(f.title)}
            </span>
        </div>`).join('');
}

function renderRiskChart() {
    const sec = state.security;
    const chart = document.getElementById('riskChart');
    const metrics = document.getElementById('riskMetrics');
    
    if (sec.risk_by_asset) {
        const assets = Object.entries(sec.risk_by_asset).sort((a, b) => b[1] - a[1]).slice(0, 8);
        const maxVal = assets.length > 0 ? assets[0][1] : 1;
        chart.innerHTML = assets.map(([asset, score]) => `
            <div class="proxy-item">
                <span class="mono" style="flex: 1;">${esc(asset)}</span>
                <div style="flex: 2; margin: 0 10px;">
                    <div class="progress-bar" style="height: 8px;">
                        <div class="progress-fill" style="width: ${Math.max(5, (score / maxVal) * 100)}%; background: ${score > 8 ? 'var(--danger-color)' : score > 4 ? 'var(--warning-color)' : 'var(--primary-color)'};"></div>
                    </div>
                </div>
                <span class="mono" style="min-width: 40px; text-align: right;">${score.toFixed(1)}</span>
            </div>`).join('');
    } else {
        chart.innerHTML = '<p class="empty-state">Calculating risk...</p>';
    }
    
    metrics.innerHTML = `
        <div class="metric small">
            <span class="metric-value" style="color: var(--success-color);">${sec.accepted || 0}</span>
            <span class="metric-label">Accepted</span>
        </div>
        <div class="metric small">
            <span class="metric-value" style="color: var(--danger-color);">${sec.rejected || 0}</span>
            <span class="metric-label">Rejected</span>
        </div>
    `;
}

// ---------------------------------------------------------------------------
// Live Credentials Display
// ---------------------------------------------------------------------------

function renderLiveCredentials() {
    const tbody = document.getElementById('bruteResultsBody');
    const count = document.getElementById('credCount');
    count.textContent = state.liveCredentials.length;
    
    // Show the last 50 credentials, newest first
    const recent = state.liveCredentials.slice(-50).reverse();
    tbody.innerHTML = recent.map(c => `
        <tr class="${c.accepted ? 'accepted' : 'rejected'}">
            <td>${c.time || '-'}</td>
            <td>${esc(c.asset_id || '-')}</td>
            <td>${esc(c.username || '-')}</td>
            <td>${esc(c.password || '-')}</td>
            <td>${esc(c.protocol || '-')}</td>
            <td>
                <span class="${c.accepted ? 'accepted' : 'rejected'}">
                    ${c.accepted ? '✓ Accepted' : '✗ Rejected'}
                </span>
            </td>
            <td>${esc(c.proxy_used || 'direct')}</td>
        </tr>`).join('');
    
    // Auto-scroll to bottom if enabled
    if (state.autoScroll) {
        const container = document.getElementById('bruteResults');
        container.scrollTop = container.scrollHeight;
    }
}

// ---------------------------------------------------------------------------
// Actions: pool
// ---------------------------------------------------------------------------

async function refreshPool() {
    const maxProxies = parseInt(document.getElementById('maxProxies').value, 10) || 600;
    const timeout = parseFloat(document.getElementById('poolTimeout').value) || 5;
    try {
        const r = await api('/pool/refresh', {
            method: 'POST',
            body: { max_proxies: maxProxies, concurrency: 80, timeout, include_file: true },
        });
        if (r.started === false) {
            notify(r.message || 'refresh already running', 'info');
        } else {
            notify('Refresh started...', 'info');
        }
        pollRefresh();
    } catch (e) {
        notify(`Refresh failed: ${e.message}`, 'error');
    }
}

function pollRefresh() {
    if (state.pollTimer) return;
    const prog = document.getElementById('refreshProgress');
    prog.classList.remove('hidden');
    document.getElementById('refreshPoolBtn').disabled = true;
    state.pollTimer = setInterval(async () => {
        try {
            const s = await api('/pool/refresh-status');
            const p = s.progress || {};
            prog.innerHTML = `<div class="progress-bar"><div class="progress-fill" style="width:${p.total ? Math.round(100 * p.done / p.total) : 0}%"></div></div>
                <span class="progress-text">${esc(p.stage || 'working')} — ${p.done || 0}/${p.total || 0}</span>`;
            if (!s.refreshing) {
                clearInterval(state.pollTimer);
                state.pollTimer = null;
                document.getElementById('refreshPoolBtn').disabled = false;
                await loadAllData();
                if (s.error) {
                    notify(`Refresh error: ${s.error}`, 'error');
                } else {
                    const alive = s.result?.alive ?? state.pool.length;
                    notify(`Pool refreshed: ${alive} live proxies`, 'success');
                }
                setTimeout(() => prog.classList.add('hidden'), 1500);
            }
        } catch (e) {
            clearInterval(state.pollTimer);
            state.pollTimer = null;
            document.getElementById('refreshPoolBtn').disabled = false;
            prog.classList.add('hidden');
            notify(`Poll failed: ${e.message}`, 'error');
        }
    }, 1000);
}

async function clearPool() {
    if (!confirm('Clear the entire live proxy pool?')) return;
    try {
        await api('/pool/clear', { method: 'POST' });
        await loadAllData();
        notify('Pool cleared', 'success');
    } catch (e) { notify(e.message, 'error'); }
}

async function removeFromPool(address) {
    try {
        await api('/pool/remove', { method: 'POST', body: { proxy: address } });
        await loadAllData();
    } catch (e) { notify(e.message, 'error'); }
}

// ---------------------------------------------------------------------------
// Actions: routing
// ---------------------------------------------------------------------------

async function routeTest() {
    const url = document.getElementById('routeUrl').value.trim();
    const method = document.getElementById('routeMethod').value;
    const retries = parseInt(document.getElementById('routeRetries').value, 10) || 5;
    if (!url) { notify('Enter a URL', 'error'); return; }
    const btn = document.getElementById('routeBtn');
    const out = document.getElementById('routeResult');
    btn.disabled = true;
    out.classList.remove('hidden');
    out.className = 'route-result loading';
    out.innerHTML = `<span class="spinner small"></span> Routing ${esc(method)} ${esc(url)} through the pool...`;
    try {
        const r = await api('/route/test', {
            method: 'POST',
            body: { url, method, retries },
        });
        if (r.ok) {
            out.className = 'route-result success';
            out.innerHTML = `
                <div><strong>✓ Routed via pool</strong> — HTTP ${r.status_code} in ${r.latency}s (${r.content_length} bytes)</div>
                <pre>${esc(r.body_preview || '')}</pre>`;
            notify(`Routed OK: HTTP ${r.status_code}`, 'success');
        } else {
            out.className = 'route-result error';
            out.innerHTML = `<div><strong>✗ Failed</strong> — ${esc(r.error)} (after ${r.latency}s)</div>`;
            notify(`Routing failed: ${r.error}`, 'error');
        }
    } catch (e) {
        out.className = 'route-result error';
        out.innerHTML = `<div><strong>✗ Error</strong> — ${esc(e.message)}</div>`;
    } finally {
        btn.disabled = false;
    }
}

// ---------------------------------------------------------------------------
// Actions: sources
// ---------------------------------------------------------------------------

async function toggleSource(name) {
    try {
        await api('/sources/toggle', { method: 'POST', body: { name } });
        await loadAllData();
    } catch (e) { notify(e.message, 'error'); }
}

async function removeSource(name) {
    if (!confirm(`Delete source '${name}'?`)) return;
    try {
        await api('/sources/remove', { method: 'POST', body: { name } });
        await loadAllData();
        notify(`Source '${name}' deleted`, 'success');
    } catch (e) { notify(e.message, 'error'); }
}

async function testSource(name) {
    notify(`Testing '${name}'...`, 'info');
    try {
        const r = await api('/sources/test', { method: 'POST', body: { name } });
        if (r.success) {
            notify(`'${name}' → ${r.proxy_count} proxies`, 'success');
        } else {
            notify(`'${name}' failed: ${r.last_error || 'unknown'}`, 'error');
        }
        await loadAllData();
    } catch (e) { notify(e.message, 'error'); }
}

async function restoreDefaults() {
    if (!confirm('Reset sources to the built-in curated list? Your custom sources will be lost.')) return;
    // Delete all, then we rely on the manager to re-seed built-ins on next load.
    try {
        for (const s of state.sources) {
            await api('/sources/remove', { method: 'POST', body: { name: s.name } });
        }
        // Removing all leaves an empty file; trigger a reload by adding+removing a dummy
        // so the manager re-seeds built-ins.
        await api('/sources/add', { method: 'POST', body: { name: '__reseed__', url: 'about:blank', type: 'text', protocol: 'http' } });
        await api('/sources/remove', { method: 'POST', body: { name: '__reseed__' } });
        await loadAllData();
        notify('Defaults restored', 'success');
    } catch (e) { notify(e.message, 'error'); }
}

// ---------------------------------------------------------------------------
// Actions: file
// ---------------------------------------------------------------------------

async function addProxy(e) {
    e.preventDefault();
    const proxy = document.getElementById('proxyInput').value.trim();
    try {
        const r = await api('/file/add', { method: 'POST', body: { proxy } });
        if (!r.success) notify('Invalid or duplicate proxy', 'error');
        await loadAllData();
        closeModal('addProxyModal');
        document.getElementById('addProxyForm').reset();
    } catch (e) { notify(e.message, 'error'); }
}

async function removeFromFile(proxy) {
    try {
        await api('/file/remove', { method: 'POST', body: { proxy } });
        await loadAllData();
    } catch (e) { notify(e.message, 'error'); }
}

async function clearFile() {
    if (!confirm('Clear all proxies from the file?')) return;
    try {
        await api('/file/clear', { method: 'POST' });
        await loadAllData();
        notify('File cleared', 'success');
    } catch (e) { notify(e.message, 'error'); }
}

async function validateFile() {
    showLoading('Validating file proxies...');
    try {
        const r = await api('/file/validate', { method: 'POST', body: { timeout: 5 } });
        await loadAllData();
        notify(`File validated: ${r.alive} alive`, 'success');
    } catch (e) { notify(e.message, 'error'); }
    finally { hideLoading(); }
}

// ---------------------------------------------------------------------------
// Actions: bruteforce
// ---------------------------------------------------------------------------

async function startBrute() {
    try {
        const btn = document.getElementById('bruteStartBtn');
        btn.disabled = true;
        showLoading('Starting bruteforce...');
        
        const config = state.brute.config;
        const result = await api('/brute/start', {
            method: 'POST',
            body: {
                mode: config.mode,
                concurrency: config.concurrency,
                per_host_max: config.perHostMax,
                per_host_interval: config.perHostInterval,
                global_rate: config.globalRate,
                dry_run: config.dryRun,
                enable_proxy: config.enableProxy,
                proxy_sources: config.proxySources,
                assets_path: config.assetsPath,
                credentials_path: config.credentialsPath,
                vendors: config.vendors || undefined,
                incremental_report: config.incrementalReport,
            },
        });
        
        if (result.started) {
            state.brute.running = true;
            btn.disabled = false;
            document.getElementById('bruteStopBtn').disabled = false;
            document.getElementById('bruteStartBtn').disabled = true;
            document.getElementById('bruteProgress').classList.remove('hidden');
            pollBruteProgress();
        } else {
            notify(result.message || 'Bruteforce already running', 'info');
            btn.disabled = false;
        }
    } catch (e) {
        notify(`Bruteforce start failed: ${e.message}`, 'error');
        document.getElementById('bruteStartBtn').disabled = false;
    } finally {
        hideLoading();
    }
}

async function stopBrute() {
    try {
        const result = await api('/brute/stop', { method: 'POST' });
        state.brute.running = false;
        document.getElementById('bruteStartBtn').disabled = false;
        document.getElementById('bruteStopBtn').disabled = true;
        if (state.brute.pollTimer) {
            clearInterval(state.brute.pollTimer);
            state.brute.pollTimer = null;
        }
        notify(result.message || 'Bruteforce stopped', 'success');
    } catch (e) {
        notify(`Bruteforce stop failed: ${e.message}`, 'error');
    }
}

function pollBruteProgress() {
    if (state.brute.pollTimer) return;

    state.brute.pollTimer = setInterval(async () => {
        try {
            const status = await api('/brute/state');
            state.brute.state = status;
            state.brute.running = status.running;

            // Update progress display (real-time, per credential)
            const progressBar = document.getElementById('bruteProgressBar');
            const progressText = document.getElementById('bruteProgressText');
            progressBar.style.width = `${status.progress_percent}%`;

            let progressMsg = `Progress: ${status.progress_percent.toFixed(0)}%`;
            if (status.total_attempts > 0) {
                progressMsg += ` — ${status.total_attempts} attempts`;
            }
            if (status.current_asset) {
                progressMsg += ` — ${status.current_asset}`;
            }
            if (status.current_credential) {
                progressMsg += `/${status.current_credential}`;
            }
            progressText.textContent = progressMsg;

            // Update metrics (correct sources)
            document.getElementById('bruteAssets').textContent = status.total_assets || 0;
            document.getElementById('bruteCreds').textContent = status.total_credentials || 0;
            document.getElementById('bruteAttempts').textContent = status.total_attempts || 0;
            document.getElementById('bruteAccepted').textContent = status.accepted;
            document.getElementById('bruteRejected').textContent = status.rejected;
            document.getElementById('bruteCurrent').textContent =
                status.current_asset || '-';

            // Live results: refresh the table while running so the user sees
            // each attempt (and its proxy/path) appear in real time.
            const live = await api('/brute/results?limit=100');
            if (live.results && live.results.length) {
                // Update state.liveCredentials and counts
                const results = live.results;
                state.liveCredentials = results;
                state.acceptedCount = results.filter(r => r.accepted).length;
                state.rejectedCount = results.filter(r => !r.accepted).length;
                
                // Update counts in UI
                document.getElementById('bruteAccepted').textContent = state.acceptedCount;
                document.getElementById('bruteRejected').textContent = state.rejectedCount;
                
                renderLiveCredentials();
            }

            // Security metrics update
            await loadSecurityData();

            // If finished, stop polling
            if (!status.running && status.finished_at > 0) {
                clearInterval(state.brute.pollTimer);
                state.brute.pollTimer = null;
                document.getElementById('bruteStartBtn').disabled = false;
                document.getElementById('bruteStopBtn').disabled = true;

                // Fetch final results
                const results = await api('/brute/results');
                state.liveCredentials = results.results || [];
                state.acceptedCount = state.liveCredentials.filter(r => r.accepted).length;
                state.rejectedCount = state.liveCredentials.filter(r => !r.accepted).length;
                renderLiveCredentials();

                if (status.error) {
                    notify(`Bruteforce failed: ${status.error}`, 'error');
                } else {
                    notify(`Bruteforce complete: ${state.acceptedCount} accepted, ${state.rejectedCount} rejected`, 'success');
                }

                // Auto-hide progress after 3s
                setTimeout(() => {
                    document.getElementById('bruteProgress').classList.add('hidden');
                }, 3000);
            }
        } catch (e) {
            console.error('Brute progress poll failed:', e);
        }
    }, 500);
}

async function showBruteConfigModal() {
    document.getElementById('bruteConfigModal').style.display = 'block';

    // Load current config from state
    const config = state.brute.config;
    document.getElementById('bruteMode').value = config.mode;
    const slider = document.getElementById('bruteConcurrencySlider');
    slider.value = config.concurrency;
    updateConcurrencyLabel(config.concurrency);
    document.getElementById('brutePerHostMax').value = config.perHostMax;
    document.getElementById('brutePerHostInterval').value = config.perHostInterval;
    document.getElementById('bruteGlobalRate').value = config.globalRate;
    document.getElementById('bruteProxySources').value = config.proxySources;
    document.getElementById('bruteDryRun').checked = config.dryRun;
    document.getElementById('bruteEnableProxy').checked = config.enableProxy;
    document.getElementById('bruteAssetsPath').value = config.assetsPath;
    document.getElementById('bruteCredentialsPath').value = config.credentialsPath;
    document.getElementById('bruteVendors').value = config.vendors;
    document.getElementById('bruteIncrementalReport').checked = config.incrementalReport;
}

function updateConcurrencyLabel(v) {
    const n = parseInt(v, 10) || 1;
    document.getElementById('bruteConcurrencyLabel').textContent =
        n === 1 ? '1 sequential' : `${n} parallel`;
    document.getElementById('bruteConcurrency').value = n;
}

async function applyBruteConfig(e) {
    e.preventDefault();

    const config = {
        mode: document.getElementById('bruteMode').value,
        concurrency: parseInt(document.getElementById('bruteConcurrency').value, 10),
        perHostMax: parseInt(document.getElementById('brutePerHostMax').value, 10),
        perHostInterval: parseFloat(document.getElementById('brutePerHostInterval').value),
        globalRate: parseFloat(document.getElementById('bruteGlobalRate').value),
        proxySources: parseInt(document.getElementById('bruteProxySources').value, 10),
        dryRun: document.getElementById('bruteDryRun').checked,
        enableProxy: document.getElementById('bruteEnableProxy').checked,
        assetsPath: document.getElementById('bruteAssetsPath').value,
        credentialsPath: document.getElementById('bruteCredentialsPath').value,
        vendors: document.getElementById('bruteVendors').value,
        incrementalReport: document.getElementById('bruteIncrementalReport').checked,
    };

    state.brute.config = config;
    closeModal('bruteConfigModal');
    notify('Configuration applied', 'success');
}

async function exportBruteResults() {
    try {
        const results = await api('/brute/results');
        const json = JSON.stringify(results.results || [], null, 2);
        const blob = new Blob([json], { type: 'application/json' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = 'brute-results.json';
        a.click();
        URL.revokeObjectURL(url);
        notify('Results exported', 'success');
    } catch (e) {
        notify(`Export failed: ${e.message}`, 'error');
    }
}

async function clearBruteResults() {
    state.liveCredentials = [];
    state.acceptedCount = 0;
    state.rejectedCount = 0;
    document.getElementById('bruteAccepted').textContent = '0';
    document.getElementById('bruteRejected').textContent = '0';
    renderLiveCredentials();
    notify('Bruteforce results cleared', 'success');
}

async function toggleAutoScroll() {
    state.autoScroll = !state.autoScroll;
    const btn = document.getElementById('autoScrollBtn');
    btn.textContent = `Auto-scroll: ${state.autoScroll ? 'ON' : 'OFF'}`;
    notify(`Auto-scroll ${state.autoScroll ? 'enabled' : 'disabled'}`, 'info');
}

async function refreshFindings() {
    showLoading('Loading findings...');
    await loadSecurityData();
    hideLoading();
    notify('Findings refreshed', 'success');
}

// ---------------------------------------------------------------------------
// Modals
// ---------------------------------------------------------------------------

function showAddSourceModal() { document.getElementById('addSourceModal').style.display = 'block'; }
function showAddProxyModal() { document.getElementById('addProxyModal').style.display = 'block'; }
function closeModal(id) { document.getElementById(id).style.display = 'none'; }

async function addSource(e) {
    e.preventDefault();
    const name = document.getElementById('sourceName').value.trim();
    const url = document.getElementById('sourceUrl').value.trim();
    const type = document.getElementById('sourceType').value;
    const protocol = document.getElementById('sourceProtocol').value;
    const description = document.getElementById('sourceDescription').value.trim();
    try {
        const r = await api('/sources/add', { method: 'POST', body: { name, url, type, protocol, description } });
        if (r.success) {
            await loadAllData();
            closeModal('addSourceModal');
            document.getElementById('addSourceForm').reset();
            notify(`Source '${name}' added`, 'success');
        } else {
            notify(r.message || 'Could not add source', 'error');
        }
    } catch (e) { notify(e.message, 'error'); }
}

// ---------------------------------------------------------------------------
// Top-level refresh + init
// ---------------------------------------------------------------------------

async function refreshAll() {
    showLoading('Reloading...');
    await loadAllData();
    await loadSecurityData();
    hideLoading();
    notify('Data refreshed', 'success');
}

// ---------------------------------------------------------------------------
// Periodic refresh
// ---------------------------------------------------------------------------

function startPeriodicRefresh() {
    // Security data every 10s
    setInterval(() => {
        loadSecurityData();
    }, 10000);
    
    // Proxy metrics every 30s
    setInterval(() => {
        loadAllData();
    }, 30000);
}

document.addEventListener('DOMContentLoaded', () => {
    loadAllData();
    loadSecurityData();
    startPeriodicRefresh();

    // Concurrency slider: live label + sync hidden field.
    const slider = document.getElementById('bruteConcurrencySlider');
    if (slider) {
        slider.addEventListener('input', () => updateConcurrencyLabel(slider.value));
    }
});
