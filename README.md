# SentinelWAF — Intelligent Web Application Firewall

SentinelWAF combines a **Go + Coraza + OWASP CRS** reverse-proxy gateway, a **Python FastAPI + scikit-learn** Intelligent Threat Detection & API backend, **PostgreSQL + Redis**, and a **React + Tailwind CSS** security dashboard, supporting both **Cloud** and **Self-Hosted (Docker)** deployments.

## Architecture
`Visitor -> Go Coraza Gateway (OWASP CRS + Redis Rate Limiter) -> FastAPI Threat Intel (IsolationForest + Stats) -> Policy Decision -> Protected Origin Website`

## Running Locally (Without Docker / Go)
### One-Command Start (Recommended)
From the project root:
```powershell
python run.py
```
*(Or `npm run dev` from the project root.)*

This starts both the **Backend API** (`http://127.0.0.1:8000`) and **React + Tailwind Dashboard** (`http://127.0.0.1:5173`) together, and stops both cleanly on `Ctrl+C`.

### Running Services Separately
1. **Start the Backend API:**
   ```powershell
   cd backend
   python -m uvicorn app.main:app --reload --port 8000
   ```
   *(Uses SQLite and in-memory rate limiting automatically when `DATABASE_URL` / `REDIS_URL` are not set.)*

2. **Install & Start the React + Tailwind Dashboard:**
   ```powershell
   cd frontend
   npm install
   npm run dev
   ```
   Open `http://127.0.0.1:5173`. Register a new account and use the **Live WAF & ML Inspection Simulator** on the Dashboard.

3. **Run Backend Tests:**
   ```powershell
   cd backend
   python -m pytest -v
   ```

## Full Stack Deployment (Docker — Self-Hosted or Cloud)
Copy `.env.example` to `.env` and run:
- **Self-Hosted:**
  ```powershell
  docker compose -f docker-compose.yml -f deploy/self-hosted/docker-compose.selfhosted.yml up --build
  ```
- **Cloud:**
  ```powershell
  docker compose -f docker-compose.yml -f deploy/cloud/docker-compose.cloud.yml up --build -d
  ```


