# 🔍 NetRecon — Internal Subnet Assessment Tool

> **AUTHORIZED USE ONLY.** This tool is intended exclusively for internal network assessments with explicit written authorization. Unauthorized scanning may violate computer fraud and abuse laws.

---

## Overview

NetRecon is a lightweight, self-contained internal network assessment tool that combines real TCP-based host discovery with web protocol detection — all accessible through a clean browser-based UI. It works like a simplified nmap focused specifically on live host discovery and web service enumeration.

Run a single Python file, open your browser, and start scanning.

---

## Features

- **Live Host Discovery** — TCP-based probing across common ports (80, 443, 22, 445) to identify alive hosts without requiring ICMP/root
- **Web Protocol Detection** — Probes for HTTP/HTTPS services on ports `:80`, `:443`, `:8080`, `:8443`, `:3000`, `:5000`, `:9090`
- **HTTP Banner Grabbing** — Pulls `Server:` headers from live web services (e.g. `nginx/1.18`, `Apache/2.4`)
- **Reverse DNS Lookup** — Resolves hostnames for live hosts
- **Risk Scoring** — Flags hosts exposing unencrypted HTTP as HIGH risk
- **Real-time Streaming** — Results stream live as each host is scanned (no waiting for full scan to finish)
- **CIDR Subnet Expansion** — Input full subnets like `192.168.1.0/24` or single IPs
- **CSV Export** — Download full scan results for reporting
- **Zero Dependencies** — Python 3.7+ stdlib only, no pip installs required

---

## Screenshots

```
╔══════════════════════════════════════════════════╗
║          NetRecon — Internal Scanner             ║
║  AUTHORIZED INTERNAL USE ONLY                   ║
╚══════════════════════════════════════════════════╝

  Backend : http://127.0.0.1:8000
  Open    : http://localhost:8000  in your browser
```

---

## Requirements

- Python 3.7 or higher
- No external packages — uses only Python standard library
- A modern browser (Chrome, Firefox, Edge)

---

## Quick Start

**1. Clone the repository**
```bash
git clone https://github.com/YOUR_USERNAME/netrecon.git
cd netrecon
```

**2. Run the server**
```bash
python3 netrecon_server.py
```

**3. Open your browser**
```
http://localhost:8000
```

**4. Start scanning**
- Enter one or more subnets in CIDR notation (e.g. `192.168.1.0/24`)
- Select which ports to probe
- Click **Initiate Scan**

---

## Usage

### Input Format

Enter subnets one per line in the input box. Supports:

```
192.168.1.0/24       # Full /24 subnet (254 hosts)
10.0.0.0/28          # Smaller subnet (14 hosts)
172.16.5.100         # Single IP address
```

> Subnets are capped at **1024 hosts** per range for safety.

### Port Selection

Toggle which ports to probe from the UI:

| Port | Protocol | Label |
|------|----------|-------|
| 80 | HTTP | Standard web |
| 443 | HTTPS | Secure web |
| 8080 | HTTP-ALT | Alternate HTTP |
| 8443 | HTTPS-ALT | Alternate HTTPS |
| 3000 | DEV-HTTP | Dev servers |
| 5000 | API | API services |
| 9090 | MGMT | Management UIs |

### Risk Scoring

| Risk Level | Condition |
|------------|-----------|
| 🔴 HIGH | Plain HTTP exposed with no HTTPS |
| 🟡 MEDIUM | Both HTTP and HTTPS, or non-standard ports open |
| 🟢 LOW | HTTPS only, or no web ports open |

---

## Configuration

Edit the constants at the top of `netrecon_server.py` to tune scan behaviour:

```python
CONNECT_TIMEOUT = 1.5    # Seconds per port probe (lower = faster on LAN)
PING_TIMEOUT    = 1.0    # Seconds for host alive check
MAX_WORKERS     = 100    # Concurrent scan threads
SERVER_HOST     = "127.0.0.1"
SERVER_PORT     = 8000
```

**Recommended settings for large subnets (/24 and above):**
```python
CONNECT_TIMEOUT = 0.8
PING_TIMEOUT    = 0.6
MAX_WORKERS     = 200
```

---

## File Structure

```
netrecon/
├── netrecon_server.py   # Python backend + embedded frontend (single file)
└── README.md            # This file
```

The frontend HTML/CSS/JS is embedded directly inside `netrecon_server.py` so the whole tool is a single file.

---

## How It Works

```
Browser UI (localhost:8000)
        │
        │  POST /api/scan  { subnets, ports }
        ▼
Python HTTP Server
        │
        ├── expand_subnet()     CIDR → list of IPs
        │
        ├── ThreadPoolExecutor  100 concurrent workers
        │       │
        │       └── scan_host(ip, ports)
        │               ├── check_host_alive()   TCP ping on ports 80,443,22,445
        │               ├── resolve_hostname()   Reverse DNS
        │               └── probe_port()         Per-port connect + banner grab
        │
        └── Stream NDJSON back to browser (results appear live)
```

---

## Output / Export

Results can be exported as a CSV file directly from the browser UI. The CSV includes:

| Column | Description |
|--------|-------------|
| IP | Host IP address |
| Hostname | Reverse DNS hostname (if resolved) |
| Status | LIVE or DOWN |
| Latency | TCP connect latency in ms |
| OpenPorts | Semicolon-separated list of open web ports |
| Services | Detected service banners |
| Risk | LOW / MEDIUM / HIGH |

---

## Legal & Ethical Use

This tool performs **active TCP probing** on network hosts. You must have explicit, written authorization before scanning any network or system you do not personally own.

- ✅ Scanning your own home or lab network
- ✅ Authorized internal assessments with written sign-off
- ✅ Penetration testing engagements with a signed scope of work
- ❌ Scanning networks without permission
- ❌ Public internet scanning
- ❌ Any use that violates local computer fraud or abuse laws

The authors assume no responsibility for unauthorized or illegal use of this tool.

---

## License

MIT License — see [LICENSE](LICENSE) for details.

---

## Contributing

Pull requests are welcome. For major changes, please open an issue first to discuss what you'd like to change.

---

*Built for internal security teams. Use responsibly.*
