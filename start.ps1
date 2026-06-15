# =====================================================================
#  JARVIS launcher
#  Starts the FastAPI backend and the React (Vite) frontend, each in its
#  own PowerShell window. Run from anywhere:  .\start.ps1
# =====================================================================

$ErrorActionPreference = "Stop"
$root = $PSScriptRoot
$frontend = Join-Path $root "frontend"

Write-Host "JARVIS launcher starting..." -ForegroundColor Cyan

# --- 1. Free port 8000 if a previous backend is still holding it -----
$listeners = Get-NetTCPConnection -LocalPort 8000 -State Listen -ErrorAction SilentlyContinue
if ($listeners) {
    foreach ($l in $listeners) {
        Write-Host "Releasing port 8000 (killing PID $($l.OwningProcess))..." -ForegroundColor Yellow
        Stop-Process -Id $l.OwningProcess -Force -ErrorAction SilentlyContinue
    }
    Start-Sleep -Seconds 2
}

# --- 2. Backend: uvicorn in its own window ---------------------------
Write-Host "Launching backend (FastAPI on http://127.0.0.1:8000)..." -ForegroundColor Green
Start-Process powershell -ArgumentList @(
    "-NoExit",
    "-Command",
    "cd '$root'; python -m uvicorn server:app --host 127.0.0.1 --port 8000"
)

# --- 3. Frontend: vite dev server in its own window ------------------
if (-not (Test-Path (Join-Path $frontend "node_modules"))) {
    Write-Host "Frontend dependencies not installed. Running 'npm install' first..." -ForegroundColor Yellow
    Start-Process powershell -ArgumentList @(
        "-NoExit",
        "-Command",
        "cd '$frontend'; npm install; npm run dev"
    )
} else {
    Write-Host "Launching frontend (Vite on http://localhost:5173)..." -ForegroundColor Green
    Start-Process powershell -ArgumentList @(
        "-NoExit",
        "-Command",
        "cd '$frontend'; npm run dev"
    )
}

Write-Host ""
Write-Host "Two windows opened: BACKEND and FRONTEND." -ForegroundColor Cyan
Write-Host "Open the dashboard at the URL the frontend window prints (usually http://localhost:5173)." -ForegroundColor Cyan
Write-Host "To stop: press Ctrl+C in each window (do not just close them)." -ForegroundColor Cyan
