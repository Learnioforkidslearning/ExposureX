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

## Status
Implemented: scanner, demo mode, risk engine, recommendations, URL checker, 3D hero, 5 unit tests.
NOT yet built: SQLite/history, login, PDF report, charts, timeline page, quiz, separate pages, GSAP.
The XposedOrNot response fields in `parse_analytics` were written from memory and must be checked against https://xposedornot.com/api_doc.

## ExposureX 2.0 progress (Sem 5)
Done: SQLite (backend/db.py), register/login, opt-in scan history, delete history, local password strength checker.
Next: verify XposedOrNot parsing, PDF reports, analytics charts, ExposureX Guard extension, email-domain security, quiz.
Set APP_SECRET in your environment before real use. The database file is created in database/ (git-ignored).
Note: on a free Render server the file system can reset, so saved history there may not last. Account/history is meant for the local version for now.
