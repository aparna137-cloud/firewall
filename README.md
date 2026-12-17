# SentinelWAF — Enterprise Network Device Discovery, Firewall Monitoring & Web Security Platform

SentinelWAF is a Python (FastAPI + SQLite) and React cybersecurity monitoring platform built for local Windows / Linux network visibility, LAN device discovery, Windows Defender Firewall monitoring, WAF proxy inspection, and enterprise incident correlation.

---

## Key Capabilities

1. **Local Wi-Fi / LAN Device Discovery (`backend/app/modules/lan_scanner.py`)**
   - Automatically detects local network interfaces, IPv4 addresses, subnet masks, CIDRs, and default gateways (`ipconfig` on Windows, `ip -4 addr` on Linux).
   - Performs authorized ARP neighbor scanning on owned subnets using native Windows `iphlpapi.SendARP` + `GetIpNetTable` (with `arp -a` fallback), reverse DNS hostname lookup, IEEE OUI hardware vendor lookup, and device type classification (`Router`, `PC`, `Laptop`, `Mobile`, `IoT`, `Unknown`).
   - Tracks `Online` / `Offline` state, `first_seen`, `last_seen`, newly joined devices, disconnected devices, unknown devices, duplicate IP / ARP conflicts, and optional authorized common TCP port checks.

2. **OS Firewall Monitoring (`backend/app/modules/windows_firewall.py`)**
   - Inspects Windows Defender Firewall profile states (`Domain`, `Private`, `Public`) via `netsh advfirewall show allprofiles` (or UFW on Linux).
   - Reads real Windows Firewall dropped/allowed log entries from `%SystemRoot%\System32\LogFiles\Firewall\pfirewall.log` when accessible and merges them with SentinelWAF security event logs.
   - Separates confirmed live OS socket activity (`Incoming`, `Outgoing`, `Open Listening Ports`, `Suspicious Connection Alerts`) from ARP LAN discovery — never fabricating traffic or device entries.

3. **SOC Device Management & Enterprise Security Console**
   - Allowlist trusted devices or remove them from the allowlist.
   - Administrator-confirmed device blocking (`POST /api/discovery/devices/{ip}/block` requires explicit confirmation — never auto-blocks), syncing SentinelWAF blocklists and creating Windows Defender Firewall inbound/outbound block rules when running with Administrator privileges.
   - Full Enterprise FMC-inspired SentinelWAF sections: Security Overview, Unified Events, Connection Monitoring, Attack Detection Matrix, Threat Intelligence, Incident Management, Firewall Policies, Analytics, Reports, Notifications, System Health, Audit Logs, and RBAC Settings.

---

## Project Structure

```text
firewall/
├── run.py                                  # Single-command launcher (backend + frontend)
├── README.md
├── docker-compose.yml                      # Containerized multi-service deployment
├── backend/
│   ├── requirements.txt                    # Python dependencies
│   ├── app/
│   │   ├── main.py                         # FastAPI application entrypoint
│   │   ├── config.py                       # Runtime configuration & DB URL
│   │   ├── core/                           # RBAC, sanitization, WAF detector rules
│   │   ├── db/database.py                  # SQLite/PostgreSQL schema & migrations (incl. lan_devices)
│   │   └── modules/
│   │       ├── lan_scanner.py              # OS interface detection, SendARP, OUI lookup, LAN device sync
│   │       ├── windows_firewall.py         # netsh advfirewall inspection, pfirewall.log parser, OS rules
│   │       ├── network_discovery.py        # LAN Discovery, Device Management & Host Profile endpoints
│   │       ├── system_monitor.py           # Native Windows/POSIX TCP & UDP socket telemetry
│   │       └── ...                         # Auth, Threat Intel, Incidents, Policies, Reports, Proxy WAF
│   └── tests/
│       └── test_lan_discovery_firewall.py  # LAN discovery, firewall parser & device management tests
└── frontend/
    ├── package.json
    └── src/
        └── pages/enterprise/
            └── DiscoveryAndHostPages.jsx   # Dark SOC Network Discovery & Firewall Monitoring UI
```

---

## Installation & Setup

### Prerequisites
- **Python 3.10+** (verified on Python 3.13 / Windows 11)
- **Node.js 18+** and `npm`

### 1. Install Backend Dependencies
```powershell
python -m pip install -r backend/requirements.txt
```

### 2. Install Frontend Dependencies
```powershell
npm --prefix frontend install
```

---

## Running the Application

### Single-Command Local Launch (Recommended)
Starts both the FastAPI backend (`http://127.0.0.1:8000`) and Vite React frontend (`http://localhost:5173`):
```powershell
python run.py
```

### Manual Backend & Frontend Launch
Backend:
```powershell
uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000 --reload
```
Frontend:
```powershell
npm --prefix frontend run dev -- --host 127.0.0.1 --port 5173
```

### Docker Compose Deployment
```powershell
docker compose up --build
```

---

## Windows Defender Firewall & Privilege Configuration

SentinelWAF runs safely as a standard user for LAN discovery (`SendARP`), socket visibility, and policy allowlist/blocklist tracking. To enable **kernel-level Windows Firewall packet logging** and **automated OS-level `netsh` block rules**:

1. **Run Backend as Administrator (Optional, required only for OS-level `netsh` rule creation & reading protected `pfirewall.log`):**
   Open **PowerShell as Administrator** inside the project folder and start SentinelWAF:
   ```powershell
   python run.py
   ```
2. **Enable Windows Defender Firewall Dropped-Packet Logging:**
   In an **Administrator PowerShell**:
   ```powershell
   netsh advfirewall set allprofiles logging droppedpackets enable
   netsh advfirewall set allprofiles logging filename %systemroot%\system32\LogFiles\Firewall\pfirewall.log
   ```
   *(If `pfirewall.log` is inaccessible under a non-admin account, the Network Discovery & Firewall SOC page transparently reports permission requirements instead of fabricating blocked attempts.)*

---

## Running Tests & Verification

Run the Python test suite:
```powershell
python -m pytest -v backend/tests/
```
Build the React production bundle:
```powershell
npm --prefix frontend run build
```

---

## Monitoring Scope & Ethical Usage Notice
- Only scan networks you own or have explicit written permission to monitor. The **Network Discovery** UI and `/api/discovery/scan-lan` require explicit ownership authorization before scanning.
- Active LAN discovery detects hosts visible on the local broadcast domain from your active network interface (`SendARP` / ARP table). Isolated client-to-client Wi-Fi APs (`AP Isolation`) or remote routed subnets cannot be enumerated without an agent on that segment.
