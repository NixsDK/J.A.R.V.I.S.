"""
JARVIS FastAPI Backend
======================

Wraps the offline `CyberJarvis` security engine in a local REST API so the
React + Three.js frontend can drive it. Run with:

    uvicorn server:app --host 127.0.0.1 --port 8000 --reload

The engine is instantiated once at startup with voice mode OFF; the frontend
can toggle the microphone on/off dynamically through /api/settings/voice.

Endpoints
---------
    POST /api/action/code-red      -> trigger the host lockdown kill-switch
    POST /api/action/analyze-ip    -> AbuseIPDB reputation lookup for an IP
    POST /api/action/analyze-file  -> SHA-256 audit of a local file path
    GET  /api/status               -> live system + network status snapshot
    GET  /api/logs                 -> recent backend log lines (terminal panel)
    POST /api/settings/voice       -> toggle the Vosk listening thread on/off
"""

import threading

from fastapi import FastAPI, File, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from jarvis import CyberJarvis

# ---------------------------------------------------------------------------
#  Engine bootstrap
# ---------------------------------------------------------------------------
# Start with the microphone OFF so the server boots instantly and on machines
# with no audio device. The operator opts into voice from the UI.
jarvis = CyberJarvis(voice_enabled=False)

app = FastAPI(title="JARVIS Security API", version="1.0.0")

# CORS: the Vite dev server runs on a different origin (5173) than this API
# (8000), so the browser needs explicit permission to call us. We allow the
# common local dev origins. For a packaged app you'd lock this down further.
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---------------------------------------------------------------------------
#  Request models
# ---------------------------------------------------------------------------

class IPRequest(BaseModel):
    ip: str


class FileRequest(BaseModel):
    path: str


class EmailRequest(BaseModel):
    path: str


class RawEmailRequest(BaseModel):
    raw: str
    name: str = "pasted-email"


class VoiceRequest(BaseModel):
    enabled: bool


# ---------------------------------------------------------------------------
#  Endpoints
# ---------------------------------------------------------------------------

@app.get("/api/status")
def get_status():
    """Live system + network status for the dashboard and 3D HUD."""
    return jarvis.get_status()


@app.get("/api/logs")
def get_logs(limit: int = 100):
    """Recent backend log lines for the right-hand terminal panel."""
    return {"logs": jarvis.get_logs(limit)}


@app.post("/api/action/code-red")
def code_red():
    """Trigger the Code Red kill-switch.

    Forensic capture is fast, but the lockdown commands (which may lock the
    screen) are dispatched on a background thread so the HTTP response returns
    immediately and the UI doesn't hang waiting on the OS.
    """
    threading.Thread(target=jarvis.execute_code_red, daemon=True).start()
    return {"success": True, "message": "Code Red protocol initiated."}


@app.post("/api/action/analyze-ip")
def analyze_ip(payload: IPRequest):
    """Run the AbuseIPDB reputation lookup for a supplied IP/CIDR/log line."""
    return jarvis.analyze_ip(payload.ip)


@app.post("/api/action/analyze-file")
def analyze_file(payload: FileRequest):
    """Compute and log a SHA-256 hash for a local file path."""
    return jarvis.analyze_path(payload.path)


@app.post("/api/action/analyze-email")
def analyze_email(payload: EmailRequest):
    """Parse a local .eml file (server-side path) and return a threat report."""
    return jarvis.analyze_email(payload.path)


@app.post("/api/action/analyze-email-upload")
async def analyze_email_upload(file: UploadFile = File(...)):
    """Analyze an uploaded .eml file (browser file picker)."""
    content = await file.read()
    return jarvis.analyze_email_bytes(content, source_name=file.filename or "uploaded.eml")


@app.post("/api/action/analyze-email-raw")
def analyze_email_raw(payload: RawEmailRequest):
    """Analyze pasted raw email source (e.g. Gmail 'Show original')."""
    return jarvis.analyze_email_bytes(payload.raw, source_name=payload.name)


@app.post("/api/settings/voice")
def set_voice(payload: VoiceRequest):
    """Dynamically toggle the Vosk microphone listening thread."""
    if payload.enabled:
        ok = jarvis.start_voice()
        msg = "Voice mode enabled." if ok else "Could not enable voice mode (check mic/model)."
    else:
        jarvis.stop_voice()
        ok, msg = True, "Voice mode disabled."
    return {"success": ok, "voice_enabled": jarvis.voice_enabled, "message": msg}


@app.get("/")
def root():
    return {"service": "JARVIS Security API", "status": "online"}
