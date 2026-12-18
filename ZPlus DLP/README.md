# ZPLUS DLP — Enterprise Security Operations & Data Protection Console

[![Production Build](https://img.shields.io/badge/Build-Passing-emerald.svg)]()
[![Stack](https://img.shields.io/badge/Stack-React%20%7C%20TypeScript%20%7C%20Vite%20%7C%20MUI-blue.svg)]()
[![Enforcement](https://img.shields.io/badge/Windows%20Driver-Kernel%20Verified-green.svg)]()

Commercial enterprise Data Loss Prevention (DLP) and security operations console engineered for **ZPlus Cybersecure**, built according to the **ZPLUS DLP Frontend Development Blueprint** and **Strategic Positioning Framework**.

---

## 🛡️ Core Product Differentiators

1. **One Connected Investigation Workflow** (`/investigation`):
   - Connects user identity, workstation hardware, kernel write events, matched rules, explainable risk calculations, security alerts, and incident cases into a single chronological story.
2. **Demonstrable & Verifiable Endpoint Controls** (`/endpoints`):
   - Never displays an endpoint as protected merely because an agent service is running. Distinguishes *Configured*, *Received*, *Enforced*, and *Verified* states on Windows kernel filter drivers.
3. **Explainable DLP Decisions** (`/events`, `/policies`):
   - Explicit matched rule IDs (`RULE-USB-BLCK-01-PEM`), reason codes, regex evidence snippets, and transparent risk scoring formulas (Data Sensitivity 40%, Channel Exposure 30%, Endpoint Context 15%, User Anomaly 9%).
4. **Multi-Tenant Organization Isolation**:
   - Organization-scoped users, policies, endpoints, and reports with live tenant switching.
5. **Full 8-Step DLP Policy Builder & Dry-Run Simulator** (`/policies`):
   - Author, deploy, and test detection criteria against simulated file payloads and hardware IDs before fleet distribution.

---

## 📐 Technology Stack

- **Framework**: React 18 + TypeScript + Vite 5
- **UI & Design System**: Material-UI (MUI v5) with custom cybersecurity SOC dark theme
- **State & Data Layer**: TanStack Query + Reactive Local/Remote Storage Client with FastAPI integration
- **Visualizations**: Recharts (Telemetry Area Charts, Alert Severity Donut, Fleet Health Bars)
- **Icons**: Lucide React + Material Icons
- **Routing**: React Router v6

---

## 🗺️ Navigation Architecture

```
ZPLUS DLP — Enterprise Data Protection
[Search events, alerts, endpoints... (Ctrl+K)]
MONITOR
  ├── Overview Dashboard (/dashboard)
  ├── Endpoints Inventory & Health (/endpoints)
  ├── Event Monitoring & Telemetry (/events)
  ├── DLP Policies & Simulator (/policies)
  ├── Security Alerts (/alerts)
  └── Incidents Console (/incidents)
INVESTIGATE
  ├── Investigation Canvas (/investigation)
  ├── Risk & Analytics (/analytics)
  └── Compliance Reports (/reports)
ADMINISTRATION
  ├── Users & RBAC Matrix (/admin/users)
  ├── Immutable Audit Logs (/audit-logs)
  └── System & Driver Settings (/settings)
[API Status: Connected (FastAPI / Integrated Core)]
[Signed-in User · Organization Switcher · Help · Sign out]
```

---

## 🚀 Getting Started

### 1. Start Development Server
```bash
npm run dev
```
The console will start at `http://localhost:3000`.

### 2. Build for Production
```bash
npm run build
```
Generates optimized static assets in the `dist/` directory.

### 3. FastAPI Backend Connection
By default, the application runs with an **integrated high-performance reactive storage engine** pre-populated with realistic Windows fleet data.

To connect to your live FastAPI backend:
1. Update `.env`:
   ```env
   VITE_API_BASE_URL=http://localhost:8000
   ```
2. Or open **Settings > Tab 5 (FastAPI & SIEM API)** inside the running GUI, enter the backend URL, and click **Test & Connect**.

---

## 👥 Enterprise RBAC Roles (Test via Quick Switcher)

You can toggle roles instantly in the Topbar to test permission enforcement:
- **Platform Administrator** (`elena.rostova@zplus.io`): Full root access.
- **Organization Administrator** (`marcus.vance@zplus.io`): Fleet & user management.
- **SOC Analyst** (`alex.kumar@zplus.io`): Triage alerts, author policies, inspect events.
- **Incident Responder** (`sarah.miller@zplus.io`): Lead cases, execute & verify endpoint containment.
- **Compliance Auditor** (`rachel.adams@zplus.io`): Read-only audit logs & report exports.
- **Executive Report Viewer** (`jordan.lee@zplus.io`): High-level analytics and summaries.

---

© 2026 ZPlus Cybersecure. All rights reserved.

