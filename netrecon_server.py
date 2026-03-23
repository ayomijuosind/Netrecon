#!/usr/bin/env python3
"""
NetRecon - Internal Subnet Assessment Tool
Python backend server with real socket-based scanning.

Usage:
    python3 netrecon_server.py

Then open http://localhost:8000 in your browser.

Requirements: Python 3.7+ — no external packages needed.
AUTHORIZED USE ONLY. Only scan networks you own or have written permission to assess.
"""

import json
import socket
import struct
import threading
import ipaddress
import time
import csv
import io
import os
from http.server import HTTPServer, BaseHTTPRequestHandler
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse, parse_qs

# ─── Configuration ────────────────────────────────────────────────────────────

DEFAULT_PORTS    = [80, 443, 8080, 8443]
CONNECT_TIMEOUT  = 1.5    # seconds per port probe
PING_TIMEOUT     = 1.0    # seconds for ICMP / TCP-ping
MAX_WORKERS      = 100    # concurrent threads
SERVER_HOST      = "127.0.0.1"
SERVER_PORT      = 8000

# Well-known service banners mapped to port
PORT_SERVICE_MAP = {
    80:   "HTTP",
    443:  "HTTPS",
    8080: "HTTP-ALT",
    8443: "HTTPS-ALT",
    3000: "DEV-HTTP",
    5000: "API",
    9090: "MGMT",
    22:   "SSH",
    21:   "FTP",
    3306: "MySQL",
    5432: "PostgreSQL",
    6379: "Redis",
    27017:"MongoDB",
}

# ─── Scanning Logic ────────────────────────────────────────────────────────────

def tcp_ping(ip: str, port: int = 80, timeout: float = PING_TIMEOUT) -> tuple[bool, float]:
    """Check if host is alive via TCP connect. Returns (alive, latency_ms)."""
    start = time.monotonic()
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            latency = (time.monotonic() - start) * 1000
            return True, round(latency, 1)
    except (socket.timeout, ConnectionRefusedError, OSError):
        return False, 0.0


def check_host_alive(ip: str) -> tuple[bool, float]:
    """
    Try multiple common ports to determine if a host is alive.
    Falls back through ports 80, 443, 22, 445 before giving up.
    """
    probe_ports = [80, 443, 22, 445, 8080, 3389]
    for port in probe_ports:
        alive, latency = tcp_ping(ip, port, timeout=PING_TIMEOUT)
        if alive:
            return True, latency
    return False, 0.0


def resolve_hostname(ip: str) -> str | None:
    """Attempt reverse DNS lookup."""
    try:
        hostname = socket.gethostbyaddr(ip)[0]
        return hostname
    except (socket.herror, socket.gaierror, OSError):
        return None


def probe_port(ip: str, port: int) -> tuple[int, bool, str | None]:
    """
    Probe a single port. Returns (port, is_open, banner_or_None).
    Attempts to grab HTTP banner for web ports.
    """
    try:
        with socket.create_connection((ip, port), timeout=CONNECT_TIMEOUT) as sock:
            banner = None
            # Try HTTP banner grab on web ports
            if port in (80, 8080, 3000, 5000, 9090):
                try:
                    sock.settimeout(1.0)
                    sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode())
                    response = sock.recv(512).decode('utf-8', errors='ignore')
                    # Extract Server header
                    for line in response.split('\r\n'):
                        if line.lower().startswith('server:'):
                            banner = line.split(':', 1)[1].strip()[:40]
                            break
                    if not banner and 'HTTP/' in response:
                        # Pull status line
                        banner = response.split('\r\n')[0][:40]
                except Exception:
                    pass
            elif port in (443, 8443):
                banner = "TLS/HTTPS"
            return port, True, banner
    except (socket.timeout, ConnectionRefusedError, OSError):
        return port, False, None


def scan_host(ip: str, ports: list[int]) -> dict:
    """Full scan of a single host: alive check + port probing."""
    result = {
        "ip": ip,
        "alive": False,
        "latency": None,
        "hostname": None,
        "openPorts": [],
        "services": [],
        "banners": {},
        "risk": "low"
    }

    alive, latency = check_host_alive(ip)
    if not alive:
        return result

    result["alive"] = True
    result["latency"] = f"{latency:.1f}ms"

    # Reverse DNS (non-blocking, best-effort)
    hostname = resolve_hostname(ip)
    result["hostname"] = hostname

    # Probe all requested ports in parallel
    open_ports = []
    services = []
    banners = {}

    with ThreadPoolExecutor(max_workers=min(len(ports), 20)) as ex:
        futures = {ex.submit(probe_port, ip, p): p for p in ports}
        for fut in as_completed(futures):
            port, is_open, banner = fut.result()
            if is_open:
                open_ports.append(port)
                svc = PORT_SERVICE_MAP.get(port, f"PORT-{port}")
                if banner:
                    services.append(f"{svc} ({banner})")
                    banners[str(port)] = banner
                else:
                    services.append(svc)

    open_ports.sort()
    result["openPorts"] = open_ports
    result["services"] = services
    result["banners"] = banners

    # Risk scoring
    has_plain_http = any(p in open_ports for p in [80, 8080, 3000, 5000, 9090])
    has_https      = any(p in open_ports for p in [443, 8443])
    has_alt        = any(p in open_ports for p in [8080, 8443, 3000, 5000, 9090])

    if has_plain_http and not has_https:
        result["risk"] = "high"
    elif has_plain_http and has_https:
        result["risk"] = "medium"
    elif has_alt:
        result["risk"] = "medium"
    elif has_https:
        result["risk"] = "low"

    return result


def expand_subnet(cidr: str) -> list[str]:
    """Expand a CIDR block to individual host IPs (excludes network/broadcast)."""
    try:
        network = ipaddress.ip_network(cidr.strip(), strict=False)
        hosts = list(network.hosts())
        # Cap at 1024 hosts per subnet for safety
        return [str(h) for h in hosts[:1024]]
    except ValueError:
        # Might be a plain IP
        try:
            ipaddress.ip_address(cidr.strip())
            return [cidr.strip()]
        except ValueError:
            return []


# ─── HTTP Server ───────────────────────────────────────────────────────────────

# Inline the frontend HTML so everything is self-contained
FRONTEND_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>NetRecon — Internal Subnet Assessment</title>
<style>
  @import url('https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=Rajdhani:wght@300;400;600;700&display=swap');
  :root {
    --bg:#070b0f;--surface:#0d1117;--border:#1a2332;--border-bright:#1e3a5f;
    --accent:#00d4ff;--accent2:#00ff88;--warn:#ff8c00;--danger:#ff3366;
    --text:#c9d1d9;--muted:#4a5568;
    --mono:'Share Tech Mono',monospace;--sans:'Rajdhani',sans-serif;
  }
  *{box-sizing:border-box;margin:0;padding:0}
  body{background:var(--bg);color:var(--text);font-family:var(--sans);min-height:100vh;overflow-x:hidden}
  body::before{content:'';position:fixed;inset:0;background-image:linear-gradient(rgba(0,212,255,.03) 1px,transparent 1px),linear-gradient(90deg,rgba(0,212,255,.03) 1px,transparent 1px);background-size:40px 40px;pointer-events:none;z-index:0}
  .wrapper{position:relative;z-index:1;max-width:1100px;margin:0 auto;padding:24px 20px 60px}
  header{display:flex;align-items:center;gap:16px;margin-bottom:32px;padding-bottom:20px;border-bottom:1px solid var(--border)}
  .logo-mark{width:44px;height:44px;border:2px solid var(--accent);display:flex;align-items:center;justify-content:center;clip-path:polygon(10% 0%,90% 0%,100% 10%,100% 90%,90% 100%,10% 100%,0% 90%,0% 10%);background:rgba(0,212,255,.05)}
  .logo-mark svg{width:22px;height:22px;fill:var(--accent)}
  .header-text h1{font-family:var(--mono);font-size:20px;color:var(--accent);letter-spacing:3px;text-transform:uppercase}
  .header-text p{font-size:13px;color:var(--muted);letter-spacing:1px;text-transform:uppercase}
  .status-pill{margin-left:auto;font-family:var(--mono);font-size:11px;padding:4px 12px;border-radius:2px;border:1px solid var(--border-bright);color:var(--muted);display:flex;align-items:center;gap:6px}
  .status-pill .dot{width:6px;height:6px;border-radius:50%;background:var(--muted);transition:background .3s}
  .status-pill.scanning .dot{background:var(--accent);animation:blink .8s infinite}
  .status-pill.done .dot{background:var(--accent2)}
  .status-pill.error .dot{background:var(--danger)}
  @keyframes blink{0%,100%{opacity:1}50%{opacity:.2}}
  .config-panel{background:var(--surface);border:1px solid var(--border);padding:24px;margin-bottom:20px;position:relative;overflow:hidden}
  .config-panel::before{content:'CONFIG';position:absolute;top:10px;right:16px;font-family:var(--mono);font-size:10px;color:var(--border-bright);letter-spacing:2px}
  .config-panel::after{content:'';position:absolute;top:0;left:0;width:3px;height:100%;background:var(--accent)}
  .config-grid{display:grid;grid-template-columns:1fr 1fr;gap:16px;margin-bottom:16px}
  @media(max-width:640px){.config-grid{grid-template-columns:1fr}}
  .field label{display:block;font-family:var(--mono);font-size:10px;color:var(--muted);letter-spacing:2px;text-transform:uppercase;margin-bottom:6px}
  .field input,.field textarea{width:100%;background:var(--bg);border:1px solid var(--border);color:var(--text);font-family:var(--mono);font-size:13px;padding:10px 12px;outline:none;transition:border-color .2s;resize:vertical}
  .field input:focus,.field textarea:focus{border-color:var(--accent)}
  .field textarea{min-height:90px}
  .field input::placeholder,.field textarea::placeholder{color:var(--muted);opacity:.6}
  .ports-row{display:flex;gap:8px;flex-wrap:wrap;margin-top:12px}
  .port-badge{font-family:var(--mono);font-size:11px;padding:4px 10px;border:1px solid var(--border-bright);color:var(--accent);cursor:pointer;user-select:none;transition:all .15s}
  .port-badge.active{background:rgba(0,212,255,.1);border-color:var(--accent)}
  .port-badge:hover{border-color:var(--accent)}
  .scan-btn{margin-top:20px;width:100%;padding:14px;background:transparent;border:1px solid var(--accent);color:var(--accent);font-family:var(--mono);font-size:13px;letter-spacing:4px;text-transform:uppercase;cursor:pointer;transition:all .2s;position:relative;overflow:hidden}
  .scan-btn:hover:not(:disabled){background:rgba(0,212,255,.1);box-shadow:0 0 20px rgba(0,212,255,.2)}
  .scan-btn:disabled{opacity:.4;cursor:not-allowed}
  .progress-bar{height:2px;background:var(--border);margin-bottom:20px;position:relative;overflow:hidden}
  .progress-fill{height:100%;background:linear-gradient(90deg,var(--accent),var(--accent2));width:0%;transition:width .3s ease;box-shadow:0 0 8px rgba(0,212,255,.6)}
  .terminal{background:#050809;border:1px solid var(--border);padding:16px;font-family:var(--mono);font-size:12px;line-height:1.8;max-height:220px;overflow-y:auto;margin-bottom:20px;display:none}
  .terminal.visible{display:block}
  .terminal::-webkit-scrollbar{width:4px}
  .terminal::-webkit-scrollbar-thumb{background:var(--border-bright)}
  .log-line{display:block}.log-line.info{color:var(--muted)}.log-line.success{color:var(--accent2)}.log-line.warn{color:var(--warn)}.log-line.highlight{color:var(--accent)}.log-line.error{color:var(--danger)}
  .summary-row{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:24px}
  @media(max-width:640px){.summary-row{grid-template-columns:repeat(2,1fr)}}
  .stat-card{background:var(--surface);border:1px solid var(--border);padding:16px;text-align:center;position:relative;overflow:hidden}
  .stat-card::after{content:'';position:absolute;bottom:0;left:0;width:100%;height:2px}
  .stat-card.total::after{background:var(--muted)}.stat-card.live::after{background:var(--accent2)}.stat-card.web::after{background:var(--accent)}.stat-card.risk::after{background:var(--warn)}
  .stat-num{font-family:var(--mono);font-size:28px;font-weight:bold;display:block}
  .stat-card.total .stat-num{color:var(--text)}.stat-card.live .stat-num{color:var(--accent2)}.stat-card.web .stat-num{color:var(--accent)}.stat-card.risk .stat-num{color:var(--warn)}
  .stat-label{font-family:var(--mono);font-size:9px;color:var(--muted);letter-spacing:2px;text-transform:uppercase;margin-top:4px;display:block}
  .host-table{width:100%;border-collapse:collapse;font-size:13px}
  .host-table th{font-family:var(--mono);font-size:9px;letter-spacing:2px;color:var(--muted);text-transform:uppercase;padding:8px 12px;text-align:left;border-bottom:1px solid var(--border);background:var(--surface)}
  .host-table td{padding:10px 12px;border-bottom:1px solid var(--border);font-family:var(--mono);font-size:12px;vertical-align:middle}
  .host-table tr:hover td{background:rgba(0,212,255,.03)}
  .ip-cell{color:var(--accent)}.hostname-cell{color:var(--text);font-size:11px}
  .status-live{display:inline-block;width:7px;height:7px;border-radius:50%;background:var(--accent2);box-shadow:0 0 6px rgba(0,255,136,.6);margin-right:6px}
  .status-down{display:inline-block;width:7px;height:7px;border-radius:50%;background:var(--danger);margin-right:6px}
  .port-tag{display:inline-block;font-family:var(--mono);font-size:10px;padding:2px 7px;border-radius:2px;margin:2px 2px 2px 0;border:1px solid}
  .port-80{border-color:#4a9eff;color:#4a9eff;background:rgba(74,158,255,.08)}
  .port-443{border-color:var(--accent2);color:var(--accent2);background:rgba(0,255,136,.08)}
  .port-8080{border-color:var(--warn);color:var(--warn);background:rgba(255,140,0,.08)}
  .port-8443{border-color:#c084fc;color:#c084fc;background:rgba(192,132,252,.08)}
  .port-other{border-color:var(--muted);color:var(--muted);background:transparent}
  .port-none{color:var(--muted);font-size:11px}
  .risk-low{color:var(--accent2)}.risk-medium{color:var(--warn)}.risk-high{color:var(--danger)}
  .filter-row{display:flex;gap:8px;margin-bottom:16px;flex-wrap:wrap}
  .filter-btn{font-family:var(--mono);font-size:10px;letter-spacing:1px;padding:5px 12px;border:1px solid var(--border);background:transparent;color:var(--muted);cursor:pointer;transition:all .15s}
  .filter-btn.active,.filter-btn:hover{border-color:var(--accent);color:var(--accent);background:rgba(0,212,255,.05)}
  .export-btn{font-family:var(--mono);font-size:10px;letter-spacing:2px;padding:6px 16px;border:1px solid var(--border-bright);background:transparent;color:var(--muted);cursor:pointer;transition:all .15s}
  .export-btn:hover{border-color:var(--accent2);color:var(--accent2)}
  .section-divider{display:flex;align-items:center;gap:12px;margin:24px 0 16px;font-family:var(--mono);font-size:10px;color:var(--muted);letter-spacing:3px}
  .section-divider::before,.section-divider::after{content:'';flex:1;height:1px;background:var(--border)}
  .disclaimer{font-family:var(--mono);font-size:10px;color:var(--muted);text-align:center;padding:20px;border:1px solid var(--border);background:var(--surface);margin-top:24px;line-height:1.8}
  .disclaimer span{color:var(--warn)}
  .empty-state{text-align:center;padding:60px 20px;color:var(--muted);font-family:var(--mono);font-size:12px;letter-spacing:1px}
  .empty-state svg{opacity:.15;margin-bottom:16px;display:block;margin-left:auto;margin-right:auto}
  .conn-badge{font-family:var(--mono);font-size:10px;padding:3px 8px;border:1px solid var(--accent2);color:var(--accent2);margin-left:8px}
</style>
</head>
<body>
<div class="wrapper">
  <header>
    <div class="logo-mark">
      <svg viewBox="0 0 24 24"><path d="M12 2L2 7l10 5 10-5-10-5zM2 17l10 5 10-5M2 12l10 5 10-5"/></svg>
    </div>
    <div class="header-text">
      <h1>NetRecon <span class="conn-badge" id="connBadge">⬤ LIVE</span></h1>
      <p>Internal Subnet Assessment Tool — Real Scanner</p>
    </div>
    <div class="status-pill" id="statusPill">
      <span class="dot"></span><span id="statusText">IDLE</span>
    </div>
  </header>

  <div class="config-panel">
    <div class="config-grid">
      <div class="field">
        <label>Subnet / CIDR Ranges</label>
        <textarea id="subnetInput" placeholder="192.168.1.0/24&#10;10.0.0.0/28&#10;172.16.5.100"></textarea>
      </div>
      <div class="field">
        <label>Notes / Assessment Context</label>
        <textarea id="notesInput" placeholder="Internal Q3 assessment. Production VLAN."></textarea>
      </div>
    </div>
    <div class="field">
      <label>Web Ports to Probe</label>
      <div class="ports-row" id="portsRow">
        <span class="port-badge active" data-port="80">:80 HTTP</span>
        <span class="port-badge active" data-port="443">:443 HTTPS</span>
        <span class="port-badge active" data-port="8080">:8080 HTTP-ALT</span>
        <span class="port-badge active" data-port="8443">:8443 HTTPS-ALT</span>
        <span class="port-badge" data-port="3000">:3000 DEV</span>
        <span class="port-badge" data-port="5000">:5000 API</span>
        <span class="port-badge" data-port="9090">:9090 MGMT</span>
      </div>
    </div>
    <button class="scan-btn" id="scanBtn" onclick="startScan()">▶ INITIATE SCAN</button>
  </div>

  <div class="progress-bar" id="progressBar" style="display:none">
    <div class="progress-fill" id="progressFill"></div>
  </div>
  <div class="terminal" id="terminal"></div>

  <div id="resultsArea" style="display:none">
    <div class="summary-row" id="summaryRow"></div>
    <div class="section-divider">HOST RESULTS</div>
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;flex-wrap:wrap;gap:8px">
      <div class="filter-row" id="filterRow">
        <button class="filter-btn active" onclick="setFilter('all',this)">ALL</button>
        <button class="filter-btn" onclick="setFilter('live',this)">LIVE ONLY</button>
        <button class="filter-btn" onclick="setFilter('web',this)">WEB SERVICES</button>
        <button class="filter-btn" onclick="setFilter('risk',this)">HIGH RISK</button>
      </div>
      <button class="export-btn" onclick="exportCSV()">⬇ EXPORT CSV</button>
    </div>
    <div style="overflow-x:auto;border:1px solid var(--border)">
      <table class="host-table" id="hostTable">
        <thead><tr>
          <th>IP ADDRESS</th><th>HOSTNAME</th><th>STATUS</th>
          <th>LATENCY</th><th>OPEN WEB PORTS</th><th>SERVICES</th><th>RISK</th>
        </tr></thead>
        <tbody id="hostTableBody"></tbody>
      </table>
    </div>
    <div class="disclaimer">
      <span>⚠ AUTHORIZED USE ONLY</span> — This tool performs real TCP probing on your network.<br>
      Only scan networks you own or have explicit written authorization to assess.
    </div>
  </div>

  <div class="empty-state" id="emptyState">
    <svg width="48" height="48" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5">
      <circle cx="11" cy="11" r="8"/><path d="m21 21-4.35-4.35M11 8v3M11 14h.01"/>
    </svg>
    ENTER SUBNET RANGES AND INITIATE SCAN
  </div>
</div>

<script>
let allResults = [];
let activeFilter = 'all';
const selectedPorts = new Set(['80','443','8080','8443']);

document.querySelectorAll('.port-badge').forEach(b => {
  b.addEventListener('click', () => {
    const p = b.dataset.port;
    if (selectedPorts.has(p)) { selectedPorts.delete(p); b.classList.remove('active'); }
    else { selectedPorts.add(p); b.classList.add('active'); }
  });
});

function log(msg, type='info') {
  const t = document.getElementById('terminal');
  const ts = new Date().toLocaleTimeString('en-GB', {hour12:false});
  const line = document.createElement('span');
  line.className = `log-line ${type}`;
  line.textContent = `[${ts}] ${msg}`;
  t.appendChild(line);
  t.appendChild(document.createElement('br'));
  t.scrollTop = t.scrollHeight;
}

function setProgress(pct) { document.getElementById('progressFill').style.width = pct + '%'; }

function setStatus(state, text) {
  const pill = document.getElementById('statusPill');
  pill.className = 'status-pill ' + state;
  document.getElementById('statusText').textContent = text;
}

async function startScan() {
  const raw = document.getElementById('subnetInput').value.trim();
  if (!raw) { alert('Please enter at least one subnet.'); return; }

  const subnets = raw.split('\n').map(s => s.trim()).filter(Boolean);
  const ports = [...selectedPorts].map(Number);

  allResults = [];
  document.getElementById('scanBtn').disabled = true;
  document.getElementById('terminal').className = 'terminal visible';
  document.getElementById('progressBar').style.display = 'block';
  document.getElementById('resultsArea').style.display = 'none';
  document.getElementById('emptyState').style.display = 'none';
  document.getElementById('terminal').innerHTML = '';
  setProgress(0); setStatus('scanning', 'SCANNING');

  log('NetRecon v2.1 — Real Scanner Mode (Python backend)', 'highlight');
  log(`Subnets: ${subnets.join(', ')}`, 'info');
  log(`Ports: ${ports.join(', ')}`, 'info');
  log('─'.repeat(48), 'info');
  log('Sending scan request to backend...', 'info');

  try {
    const resp = await fetch('/api/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ subnets, ports })
    });

    if (!resp.ok) throw new Error(`Server error: ${resp.status}`);

    // Stream NDJSON results
    const reader = resp.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';

    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split('\n');
      buffer = lines.pop(); // incomplete line

      for (const line of lines) {
        if (!line.trim()) continue;
        try {
          const msg = JSON.parse(line);
          if (msg.type === 'progress') {
            setProgress(msg.pct);
            if (msg.host) {
              const h = msg.host;
              allResults.push(h);
              if (h.alive) {
                const ports_str = h.openPorts.length ? h.openPorts.join(', ') : 'no web ports';
                log(`✓ ${h.ip}${h.hostname ? ' (' + h.hostname + ')' : ''} [${h.latency}] — ${ports_str}`, 'success');
              }
            }
          } else if (msg.type === 'log') {
            log(msg.text, msg.level || 'info');
          } else if (msg.type === 'done') {
            log('─'.repeat(48), 'info');
            log(`Scan complete. ${msg.live}/${msg.total} hosts alive. ${msg.web} with web services.`, 'highlight');
            setProgress(100); setStatus('done', 'COMPLETE');
          }
        } catch(e) { /* skip bad lines */ }
      }
    }
  } catch(err) {
    log(`ERROR: ${err.message}`, 'error');
    setStatus('error', 'ERROR');
  }

  document.getElementById('scanBtn').disabled = false;
  if (allResults.length > 0) {
    renderResults();
    document.getElementById('resultsArea').style.display = 'block';
  }
}

function renderResults() {
  const live = allResults.filter(h => h.alive);
  const withWeb = allResults.filter(h => h.openPorts?.length > 0);
  const highRisk = allResults.filter(h => h.risk === 'high');
  document.getElementById('summaryRow').innerHTML = `
    <div class="stat-card total"><span class="stat-num">${allResults.length}</span><span class="stat-label">Total Hosts</span></div>
    <div class="stat-card live"><span class="stat-num">${live.length}</span><span class="stat-label">Live Hosts</span></div>
    <div class="stat-card web"><span class="stat-num">${withWeb.length}</span><span class="stat-label">Web Services</span></div>
    <div class="stat-card risk"><span class="stat-num">${highRisk.length}</span><span class="stat-label">High Risk</span></div>`;
  renderTable();
}

function setFilter(f, btn) {
  activeFilter = f;
  document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  renderTable();
}

function renderTable() {
  let data = allResults;
  if (activeFilter === 'live') data = data.filter(h => h.alive);
  if (activeFilter === 'web') data = data.filter(h => h.openPorts?.length > 0);
  if (activeFilter === 'risk') data = data.filter(h => h.risk === 'high');
  const tbody = document.getElementById('hostTableBody');
  tbody.innerHTML = '';
  for (const h of data) {
    const tr = document.createElement('tr');
    const portTags = (h.openPorts||[]).map(p => {
      const cls = [80,443,8080,8443].includes(p) ? `port-${p}` : 'port-other';
      return `<span class="port-tag ${cls}">:${p}</span>`;
    }).join('');
    const svcs = (h.services||[]).map(s => `<span style="color:var(--muted);font-size:10px;display:block">${s}</span>`).join('');
    const rc = h.risk==='high'?'risk-high':h.risk==='medium'?'risk-medium':'risk-low';
    tr.innerHTML = `
      <td class="ip-cell">${h.ip}</td>
      <td class="hostname-cell">${h.hostname||'<span style="color:var(--muted)">—</span>'}</td>
      <td>${h.alive?'<span class="status-live"></span>LIVE':'<span class="status-down"></span><span style="color:var(--muted)">DOWN</span>'}</td>
      <td style="color:var(--muted);font-family:var(--mono);font-size:11px">${h.latency||'—'}</td>
      <td>${portTags||'<span class="port-none">none</span>'}</td>
      <td>${svcs||'—'}</td>
      <td class="${rc}" style="font-family:var(--mono);font-size:11px;font-weight:bold;letter-spacing:1px">${(h.risk||'—').toUpperCase()}</td>`;
    tbody.appendChild(tr);
  }
}

function exportCSV() {
  const headers = ['IP','Hostname','Status','Latency','OpenPorts','Services','Risk'];
  const rows = allResults.map(h => [h.ip, h.hostname||'', h.alive?'LIVE':'DOWN', h.latency||'',
    (h.openPorts||[]).join(';'), (h.services||[]).join(';'), h.risk||'']);
  const csv = [headers,...rows].map(r => r.map(c => `"${c}"`).join(',')).join('\n');
  const a = document.createElement('a');
  a.href = 'data:text/csv;charset=utf-8,' + encodeURIComponent(csv);
  a.download = `netrecon_${new Date().toISOString().slice(0,10)}.csv`;
  a.click();
}
</script>
</body>
</html>"""


class NetReconHandler(BaseHTTPRequestHandler):

    def log_message(self, format, *args):
        # Suppress default server logs unless it's an error
        if args and str(args[1]).startswith(('4','5')):
            super().log_message(format, *args)

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path in ('/', '/index.html'):
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.end_headers()
            self.wfile.write(FRONTEND_HTML.encode())
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        parsed = urlparse(self.path)
        if parsed.path == '/api/scan':
            self._handle_scan()
        else:
            self.send_response(404)
            self.end_headers()

    def do_OPTIONS(self):
        self.send_response(200)
        self._cors_headers()
        self.end_headers()

    def _cors_headers(self):
        self.send_header('Access-Control-Allow-Origin', '*')
        self.send_header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS')
        self.send_header('Access-Control-Allow-Headers', 'Content-Type')

    def _send_ndjson(self, obj):
        line = json.dumps(obj) + '\n'
        self.wfile.write(line.encode())
        self.wfile.flush()

    def _handle_scan(self):
        content_length = int(self.headers.get('Content-Length', 0))
        body = self.rfile.read(content_length)
        try:
            payload = json.loads(body)
        except json.JSONDecodeError:
            self.send_response(400)
            self.end_headers()
            return

        subnets = payload.get('subnets', [])
        ports   = [int(p) for p in payload.get('ports', DEFAULT_PORTS)]

        # Expand all subnets to individual IPs
        all_ips = []
        for subnet in subnets:
            ips = expand_subnet(subnet)
            all_ips.extend(ips)

        total = len(all_ips)

        # Start streaming response
        self.send_response(200)
        self.send_header('Content-Type', 'application/x-ndjson')
        self.send_header('Transfer-Encoding', 'chunked')
        self._cors_headers()
        self.end_headers()

        self._send_ndjson({"type":"log","text":f"Expanded {len(subnets)} subnet(s) → {total} host addresses","level":"info"})
        self._send_ndjson({"type":"log","text":f"Launching {MAX_WORKERS} concurrent probes","level":"info"})

        done = 0
        live_count = 0
        web_count  = 0

        with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
            future_to_ip = {executor.submit(scan_host, ip, ports): ip for ip in all_ips}
            for future in as_completed(future_to_ip):
                result = future.result()
                done  += 1
                if result['alive']:   live_count += 1
                if result['openPorts']: web_count += 1
                pct = round((done / total) * 100)
                try:
                    self._send_ndjson({"type":"progress","pct":pct,"host":result})
                except BrokenPipeError:
                    break

        try:
            self._send_ndjson({"type":"done","total":total,"live":live_count,"web":web_count})
        except BrokenPipeError:
            pass


# ─── Entry Point ───────────────────────────────────────────────────────────────

def main():
    print(f"""
╔══════════════════════════════════════════════════╗
║          NetRecon — Internal Scanner             ║
║  AUTHORIZED INTERNAL USE ONLY                   ║
╚══════════════════════════════════════════════════╝

  Backend : http://{SERVER_HOST}:{SERVER_PORT}
  Open    : http://localhost:{SERVER_PORT}  in your browser

  Press Ctrl+C to stop.
""")
    server = HTTPServer((SERVER_HOST, SERVER_PORT), NetReconHandler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[!] Server stopped.")


if __name__ == '__main__':
    main()
