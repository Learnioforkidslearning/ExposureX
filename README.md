# ExposureX (core build)
Email exposure scanner + explainable risk score + URL pattern checker. FastAPI backend serves the frontend.

## Run on Windows 11 (PowerShell, inside the ExposureX folder)
```
py -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r backend\requirements.txt
cd backend
uvicorn main:app --reload
```
Open http://127.0.0.1:8000. If activation is blocked: `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`.
Tests: `pytest tests` (from the ExposureX folder, venv active).

## Hosted demo
The root `index.html` is a static demo (sample data only) that GitHub Pages serves. Settings > Pages > branch main, folder / (root).

## Features (ExposureX 2.0, Sem 5)
- Email exposure scan with live XposedOrNot data (demo mode with labelled sample data)
- Company-and-year summary, incident details, explainable 0-100 risk score, recommendations
- SQLite database, register/login, opt-in scan history, delete history (`backend/db.py`)
- PDF security report (`POST /api/report`, ReportLab)
- Analytics dashboard: exposure categories, score factors, score history (Chart.js) and a risk gauge
- Email domain security: SPF, DKIM (common selectors only) and DMARC via public DNS (`POST /api/domain-check`)
- Security awareness quiz, local password strength checker, URL risk checker
- ExposureX Guard Chrome/Edge extension in `extension/` (see its README)

## Run locally (Windows)
```
py -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r backend\requirements.txt
cd backend
uvicorn main:app --reload
```
Open http://127.0.0.1:8000. Set `APP_SECRET` (see `.env.example`). Tests: `pytest tests`.

## Known limits
- Hosted on a free server: it may sleep, and saved accounts/history may reset when it restarts.
- Risk score is a project heuristic, not a probability. A clean result does not guarantee safety.
- DKIM check only tries common selector names. The extension and URL checker are pattern-based.
- Sem 6 (planned): threat intelligence, timeline, org insights, hardening, cloud deployment, documentation.
