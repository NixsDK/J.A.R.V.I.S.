# J.A.R.V.I.S. — Joint Automated Response & Vulnerability Inspection System

A local defensive-security toolkit for triage, threat intelligence, phishing analysis,
and incident response. JARVIS is designed for **security operators and students**
who want a hands-on SOAR-style assistant that runs entirely on their own machine.

This document explains **what the program does**, **how it is built**, **which
libraries and frameworks are used**, and **how each file fits together**.

---

## Table of contents

1. [What this program does](#what-this-program-does)
2. [Architecture overview](#architecture-overview)
3. [Operating modes](#operating-modes)
4. [Feature modules (deep dive)](#feature-modules-deep-dive)
5. [Dependencies & technologies](#dependencies--technologies)
6. [Project file reference](#project-file-reference)
7. [Configuration & secrets](#configuration--secrets)
8. [Setup & installation](#setup--installation)
9. [How to run](#how-to-run)
10. [REST API reference](#rest-api-reference)
11. [Generated artifacts](#generated-artifacts)
12. [Security model & limitations](#security-model--limitations)
13. [Safety warning](#safety-warning)

---

## What this program does

JARVIS is a **defensive** security assistant. It does not exploit systems, scan
third-party networks without permission, or perform offensive penetration testing.
Instead, it helps you:

| Capability | Purpose |
|---|---|
| **Network socket IDS** | Inspect *your* host's TCP connection table and flag established sessions on ports commonly associated with backdoors, reverse shells, and remote access abuse. |
| **File hash audit** | Compute SHA-256 fingerprints of local files and optionally check global reputation via VirusTotal. |
| **IP threat intelligence** | Query AbuseIPDB for abuse confidence scores, country, domain, and report counts. |
| **Email phishing analyzer** | Parse `.eml` messages and score phishing risk using a 4-tier heuristic engine (keywords, URLs, authentication headers, identity spoofing). |
| **Incident response (Code Red)** | Capture a forensic triage snapshot, then close user applications/browsers and lock the screen. |
| **Optional voice control** | Offline speech recognition (Vosk) + text-to-speech (pyttsx3) when enabled from the web dashboard. |
| **Web dashboard** | A React + Three.js HUD with live SIEM-style logs, controls, and threat-level visualization. |

Everything is logged to `jarvis_siem.log` in a structured, auditable format.

---

## Architecture overview

JARVIS uses a **single core engine** (`jarvis.py`) that can be driven two ways:
the **CLI menu** or the **FastAPI web server** + **React frontend**.

```mermaid
flowchart TB
    subgraph clients [User interfaces]
        CLI["CLI menu\npython jarvis.py"]
        WEB["React dashboard\nlocalhost:5173"]
    end

    subgraph backend [Python backend]
        API["server.py\nFastAPI + uvicorn :8000"]
        CORE["jarvis.py\nCyberJarvis class"]
    end

    subgraph external [External services]
        ABUSE["AbuseIPDB API"]
        VT["VirusTotal API v3"]
    end

    subgraph local [Local resources]
        ENV[".env API keys"]
        SIEM["jarvis_siem.log"]
        TRIAGE["incident_triage_*.txt"]
        VOSK["model/ Vosk speech model"]
        MIC["Microphone + speakers"]
    end

    CLI --> CORE
    WEB -->|axios REST| API
    API --> CORE
    CORE --> ABUSE
    CORE --> VT
    CORE --> ENV
    CORE --> SIEM
    CORE --> TRIAGE
    CORE --> VOSK
    CORE --> MIC
```

### Design pattern: core method + thin wrappers

Every feature in `CyberJarvis` follows the same pattern:

1. **Core method** (e.g. `analyze_ip`, `analyze_path`) — does the work, logs to SIEM, returns a **JSON-serializable dict**. Never prints directly (safe for HTTP handlers).
2. **CLI wrapper** (e.g. `query_ip`, `file_hash_audit`) — calls the core method and prints human-readable output.
3. **API endpoint** in `server.py` — calls the same core method and returns the dict as JSON.

This means the CLI, web UI, and optional voice commands all share **one implementation**.

### Logging pipeline

```
Action → CyberJarvis.logger → jarvis_siem.log (persistent file)
                            → in-memory deque (max 300 lines)
                            → /api/logs → Terminal.jsx (web UI)
```

Lines spoken by JARVIS are logged as `JARVIS: ...` and highlighted cyan in the web terminal.

---

## Operating modes

### Mode 1 — CLI (standalone)

```bash
python jarvis.py
```

Presents an interactive numbered menu. No web server, no browser, no microphone
unless you modify the code. Best for quick terminal-only triage.

### Mode 2 — Web dashboard (client–server)

Requires **two processes**:

| Process | Port | Command |
|---|---|---|
| FastAPI backend | 8000 | `python -m uvicorn server:app --host 127.0.0.1 --port 8000` |
| Vite frontend | 5173 | `cd frontend && npm run dev` |

On Windows, `start.ps1` launches both in separate PowerShell windows and frees
port 8000 if a stale process is holding it.

> **Common mistake:** running only `npm run dev` shows "backend offline" because
> the React app cannot reach the API on port 8000.

---

## Feature modules (deep dive)

### 1. Network socket IDS (`monitor_network`)

**What it does:** Reads the host TCP connection table via `psutil.net_connections()`
and flags **ESTABLISHED** connections where either the local or remote port is in
`HIGH_RISK_PORTS`:

| Port | Typical association |
|---|---|
| 4444 | Metasploit Meterpreter default |
| 1337 | Common backdoor / reverse-shell convention |
| 31337 | Classic trojan ports (Back Orifice, etc.) |
| 23 | Telnet (cleartext remote access) |
| 3389 | RDP (ransomware entry vector) |
| 5900 | VNC remote desktop |

**Implementation notes:**
- Requires sufficient OS privileges (Administrator on Windows for full socket table).
- `get_status()` uses the same port list to set `threat_level` to `CRITICAL` when
  flagged connections exist — this turns the 3D HUD red in the web UI.
- This is a **point-in-time scan**, not a continuous background daemon in CLI mode.

---

### 2. File hash audit (`analyze_path` / `file_hash_audit`)

**What it does:**

1. Validates that the path exists and is a regular file on the **machine running the backend**.
2. Streams the file through SHA-256 in **64 KB chunks** (memory-safe for large files).
3. Logs `FILE_AUDIT path=... sha256=...` to the SIEM log.
4. If `VIRUSTOTAL_API_KEY` is set, queries VirusTotal API v3:
   `GET https://www.virustotal.com/api/v3/files/{sha256}`

**VirusTotal verdict logic:**

| Condition | Verdict |
|---|---|
| ≥ 3 malicious engines, or ≥ 15% malicious ratio | HIGH RISK |
| ≥ 1 malicious, or ≥ 2 suspicious | SUSPICIOUS |
| Otherwise | CLEAN |
| HTTP 404 | Hash not in VT database yet (file never submitted globally) |

**Limitations:**
- **Local paths only** — you type `C:\Users\...\file.exe`; there is no general file upload in the web UI.
- VT lookup is **hash reputation only** — the file bytes are not uploaded to VirusTotal.
- Free VT API tier: ~**4 requests per minute**.

---

### 3. IP threat intelligence (`analyze_ip` / `query_ip`)

**What it does:**

1. Extracts the first valid IPv4 from input (handles bare IPs, CIDR notation like
   `217.195.48.0/20`, `ip:port`, or IPs embedded in log lines).
2. Calls AbuseIPDB `GET /api/v2/check` with `maxAgeInDays=90`.
3. Returns abuse confidence score, country, domain, total reports, and a verdict:

| Abuse score | Verdict |
|---|---|
| ≥ 75% | HIGH RISK |
| ≥ 25% | SUSPICIOUS |
| < 25% | CLEAN |

**Requires:** `ABUSEIPDB_API_KEY` in `.env`. Without it, analysis returns
"Threat intelligence is offline."

---

### 4. Email phishing analyzer (4-tier engine)

**What it does:** Parses RFC 822 email messages (`.eml` files or raw pasted source)
and produces a weighted `riskScore`, `verdict`, `signals[]`, and `authResults`.

#### Tier 1 — Subject & body keywords

- **High-weight keywords** (+10 each): wire transfer, bitcoin, account suspended, SSN, etc.
- **Low-weight keywords** (+3 each): urgent, invoice, verify your account, etc.
- **Subject keywords** (+6 each, capped): action required, security alert, overdue, etc.
- If SPF+DKIM+DMARC all pass and no high-weight hits exist, keyword score is reduced by 55%.

#### Tier 2 — URL & link heuristics

- IP-based URLs (+20)
- Known URL shorteners: bit.ly, t.co, tinyurl, etc. (+12)
- Credential-style `@` in URL host (+18)
- High link volume > 8 URLs (+8)
- Anchor text mentions a brand (e.g. "PayPal") but `href` points elsewhere (+22)
- HTML bodies are stripped to plain text for scanning

#### Tier 3 — Email authentication (SPF / DKIM / DMARC)

Parsed from `Authentication-Results`, `ARC-Authentication-Results`, and `Received-SPF` headers:

| Result | Score impact |
|---|---|
| DMARC fail | +40 (critical) |
| SPF fail | +25 |
| DKIM fail | +18 |
| SPF softfail | +12 |
| DMARC none | +5 |

Best results when analyzing Gmail **"Show original"** raw source (full auth headers).

#### Tier 4 — Identity & attachments

- Reply-To domain ≠ From domain (+25, critical)
- Return-Path domain ≠ From domain (+20)
- Display name references a known brand but sender uses free mail (+32, critical)
- Lookalike/typosquat domains via homoglyph normalization + `SequenceMatcher` (+35, critical)
- Dangerous attachment extensions: `.exe`, `.scr`, `.js`, `.ps1`, etc. (+30, critical)

#### Final verdict

| Condition | Verdict |
|---|---|
| Any critical signal (DMARC fail + score ≥ 20, spoof, dangerous attachment, etc.) | HIGH RISK |
| riskScore ≥ 55 | HIGH RISK |
| riskScore ≥ 22 | SUSPICIOUS |
| Otherwise | CLEAN |

**Entry points:**
- CLI option 4 — local `.eml` path
- `POST /api/action/analyze-email` — server-side path
- `POST /api/action/analyze-email-upload` — browser file picker (multipart)
- `POST /api/action/analyze-email-raw` — pasted raw source

**Test fixture:** `sample_phish.eml` included in the repo.

---

### 5. Incident response / Code Red (`execute_code_red`)

**Sequence (order matters):**

1. **Forensic snapshot** → `incident_triage_<timestamp>.txt`
   - All running processes (PID, name, user)
   - All established network connections
2. **Close applications** — Windows: PowerShell closes every process with a visible
   window, except `LOCKDOWN_SAFELIST` (Explorer, terminals, Python/JARVIS, editors).
3. **Kill browsers** — chrome, msedge, firefox, brave, opera (Windows).
4. **Lock screen** — `LockWorkStation` (Windows), `displaysleepnow` (macOS),
   `loginctl lock-session` (Linux).

**What it does NOT do:** disconnect the network. Connectivity is intentionally preserved.

**CLI vs web:**
- CLI option 9 (`execute_incident_response`) asks for `[Y/N]` confirmation first.
- Web UI shows a browser `confirm()` dialog, then dispatches lockdown on a
  **background thread** so the HTTP response returns immediately.

---

### 6. Optional voice engine

Voice is **off by default**. Enable via the web UI toggle → `POST /api/settings/voice`.

| Component | Library | Role |
|---|---|---|
| Speech-to-text | Vosk (Kaldi) | Offline recognition from microphone |
| Audio capture | PyAudio | 16 kHz mono PCM stream |
| Text-to-speech | pyttsx3 | Windows SAPI5 / cross-platform TTS |
| Grammar restriction | `ALLOWED_WORDS` | Limits recognition to known command words |

**Threading model:**
- Audio capture thread → queue → recognition thread → `process_command()`
- TTS worker thread (single consumer — pyttsx3 is not thread-safe)

**Voice commands:**

| Say | Action |
|---|---|
| `jarvis` | Wake acknowledgement |
| `code red` | Incident response |
| `scan network` | Socket IDS scan |
| `status` | Speak threat level + connection count |
| `stand down` / `stop` | Disable voice mode |

**Requires:** Vosk model folder at `./model/` (see Setup).

---

## Dependencies & technologies

### Python (`requirements.txt`)

| Package | Version | Used for |
|---|---|---|
| **psutil** | 6.1.0 | Process list, network connections, CPU/memory stats |
| **requests** | 2.32.3 | HTTP calls to AbuseIPDB and VirusTotal |
| **python-dotenv** | 1.0.1 | Load `.env` secrets at startup |
| **fastapi** | 0.115.5 | REST API framework (`server.py`) |
| **uvicorn** | 0.32.1 | ASGI server for FastAPI |
| **python-multipart** | 0.0.12 | Email file upload endpoint (multipart form) |
| **vosk** | 0.3.45 | Offline speech recognition (optional) |
| **pyaudio** | 0.2.14 | Microphone audio capture (optional) |
| **pyttsx3** | 2.90 | Text-to-speech (optional) |

**Python standard library** (no install needed): `hashlib`, `logging`, `email`,
`threading`, `subprocess`, `re`, `json`, `difflib`, `urllib.parse`, etc.

### Frontend (`frontend/package.json`)

| Package | Version | Used for |
|---|---|---|
| **react** | ^18.3.1 | UI component framework |
| **react-dom** | ^18.3.1 | React DOM rendering |
| **vite** | ^5.4.10 | Dev server and build tool |
| **@vitejs/plugin-react** | ^4.3.3 | JSX/React support in Vite |
| **axios** | ^1.7.7 | HTTP client for FastAPI backend |
| **three** | ^0.169.0 | 3D graphics (WebGL) |
| **@react-three/fiber** | ^8.17.10 | React renderer for Three.js |
| **tailwindcss** | ^3.4.14 | Utility-first CSS styling |
| **postcss** | ^8.4.47 | CSS processing pipeline |
| **autoprefixer** | ^10.4.20 | Vendor prefix automation |

### External services (API keys required)

| Service | Env variable | Endpoint used |
|---|---|---|
| [AbuseIPDB](https://www.abuseipdb.com/) | `ABUSEIPDB_API_KEY` | `GET /api/v2/check` |
| [VirusTotal](https://www.virustotal.com/) | `VIRUSTOTAL_API_KEY` | `GET /api/v3/files/{sha256}` |

### Offline assets

| Asset | Location | Purpose |
|---|---|---|
| Vosk English model | `./model/` | Speech recognition (download separately) |

---

## Project file reference

```
Cybersecurity_JARVIS/
│
├── jarvis.py                 # ★ Core engine — all security logic lives here
├── server.py                 # FastAPI REST wrapper around CyberJarvis
├── start.ps1                 # Windows launcher (backend + frontend)
├── requirements.txt          # Python dependencies
├── .env.example              # API key template (copy to .env)
├── .env                      # Your real secrets (git-ignored)
├── sample_phish.eml          # Test email for the phishing analyzer
├── jarvis_siem.log           # Auto-generated SIEM log (git-ignored in practice)
├── incident_triage_*.txt     # Auto-generated forensic reports
│
└── frontend/                 # React web dashboard
    ├── package.json          # npm dependencies and scripts
    ├── vite.config.js        # Vite bundler configuration
    ├── tailwind.config.js    # Custom cyber color palette + glow shadows
    ├── postcss.config.js     # Tailwind + Autoprefixer pipeline
    ├── index.html            # HTML shell (mounts React root)
    └── src/
        ├── main.jsx          # React entry point
        ├── index.css         # Tailwind directives + holographic grid background
        ├── App.jsx           # Main layout, 2s polling loop, action handlers
        ├── api.js            # Axios client → localhost:8000
        └── components/
            ├── ControlPanel.jsx   # Left panel: voice, IP, file, email, actions
            ├── JarvisCore.jsx     # Center: Three.js rotating torus HUD
            └── Terminal.jsx       # Right panel: colorized SIEM log stream
```

### `jarvis.py` — internal structure

| Section | Key symbols | Role |
|---|---|---|
| Configuration | `HIGH_RISK_PORTS`, `LOCKDOWN_SAFELIST`, keyword sets, `API_KEY`, `VIRUSTOTAL_API_KEY` | Constants and env-loaded secrets |
| Logging | `_BufferLogHandler`, `_setup_logging`, `get_logs` | SIEM file + in-memory ring buffer |
| Status | `get_status` | Live snapshot for web HUD |
| Voice | `start_voice`, `stop_voice`, `speak`, `process_command` | Optional STT/TTS pipeline |
| Network IDS | `monitor_network` | High-risk port scan |
| File audit | `_hash_file`, `_lookup_virustotal`, `analyze_path` | SHA-256 + VT reputation |
| IP intel | `_extract_ipv4`, `analyze_ip` | AbuseIPDB lookup |
| Email | `_analyze_message`, `_parse_email_auth`, `_analyze_urls`, etc. | 4-tier phishing engine |
| Incident response | `_capture_forensic_snapshot`, `_run_lockdown_commands`, `execute_code_red` | Forensics + lockdown |
| CLI | `main`, `MENU`, `BANNER` | Interactive menu loop |

### `server.py` — how it works

1. Instantiates **one** `CyberJarvis(voice_enabled=False)` at import time (shared singleton).
2. Registers FastAPI routes that delegate to engine methods.
3. `code_red` runs `execute_code_red` on a daemon thread (non-blocking HTTP).
4. Email upload reads multipart bytes and passes them to `analyze_email_bytes`.
5. CORS middleware allows the Vite dev origin to call the API from the browser.

### `frontend/src/App.jsx` — how it works

1. Polls `GET /api/status` and `GET /api/logs` every **2 seconds**.
2. Sets `alert` state when `threat_level === "CRITICAL"` → red 3D core.
3. Action handlers call `api.js` functions, append results to the local log view.
4. Three-column grid layout: controls (320px) | 3D core (flex) | terminal (400px).

### `frontend/src/api.js`

- Base URL: `http://localhost:8000`
- Default timeout: 15 seconds (30s may be needed for slow AbuseIPDB — handled server-side with 45s total)
- Email upload uses raw `axios.post` with `FormData` (not the JSON client) so the browser sets the multipart boundary correctly.

---

## Configuration & secrets

Copy the template and fill in your keys:

```bash
cp .env.example .env
```

```env
# AbuseIPDB — IP threat intelligence (option 3 / web "Run Threat Intel")
ABUSEIPDB_API_KEY=your_key_here

# VirusTotal — file hash reputation (option 2 / web "Compute Hash")
VIRUSTOTAL_API_KEY=your_key_here
```

| Key missing | Behavior |
|---|---|
| No `ABUSEIPDB_API_KEY` | IP analysis fails with "Threat intelligence is offline" |
| No `VIRUSTOTAL_API_KEY` | File audit still computes SHA-256; VT lookup is skipped |

`.env` is git-ignored. **Never commit API keys.**

---

## Setup & installation

### Prerequisites

- Python 3.10+ recommended
- Node.js 18+ (for web dashboard only)
- Windows, macOS, or Linux (lockdown commands are OS-specific)

### Step 1 — Python dependencies

```bash
pip install -r requirements.txt
```

> **Windows voice note:** if `pip install pyaudio` fails:
> `pip install pipwin && pipwin install pyaudio`

### Step 2 — API keys

Edit `.env` as described above.

### Step 3 — Frontend dependencies (web mode only)

```bash
cd frontend
npm install
```

### Step 4 — Vosk model (voice only)

1. Download a small English model from [alphacephei.com/vosk/models](https://alphacephei.com/vosk/models)
   (e.g. `vosk-model-small-en-us-0.15`).
2. Unzip so the folder sits at `./model/` next to `jarvis.py`:

```
Cybersecurity_JARVIS/
├── jarvis.py
└── model/
    ├── am/
    ├── conf/
    └── graph/
```

---

## How to run

### CLI only

```bash
python jarvis.py
```

```
  [1] Scan Local Network Sockets (IDS)
  [2] Perform File Hash Audit
  [3] Query IP Threat Intelligence
  [4] Analyze Suspicious Email (.eml)
  [9] EXECUTE INCIDENT RESPONSE (Isolate Host)
  [0] Exit
```

### Web dashboard — Windows

```powershell
.\start.ps1
```

Opens backend (:8000) and frontend (:5173) in separate windows.
Browse to `http://localhost:5173`.

### Web dashboard — manual

**Terminal 1** (project root):

```bash
python -m uvicorn server:app --host 127.0.0.1 --port 8000
```

**Terminal 2** (`frontend/`):

```bash
npm run dev
```

Restart the backend after editing `jarvis.py` or `.env`.

---

## REST API reference

Base URL: `http://127.0.0.1:8000`

### Status & telemetry

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/` | Health check (`{"service": "JARVIS Security API", "status": "online"}`) |
| `GET` | `/api/status` | CPU, memory, connections, threat level, voice state |
| `GET` | `/api/logs?limit=100` | Recent SIEM log lines |

### Security actions

| Method | Endpoint | Body | Description |
|---|---|---|---|
| `POST` | `/api/action/code-red` | — | Forensic snapshot + lockdown (async) |
| `POST` | `/api/action/analyze-ip` | `{ "ip": "8.8.8.8" }` | AbuseIPDB lookup |
| `POST` | `/api/action/analyze-file` | `{ "path": "C:\\\\file.exe" }` | SHA-256 + VirusTotal |
| `POST` | `/api/action/analyze-email` | `{ "path": "C:\\\\mail.eml" }` | Local .eml path |
| `POST` | `/api/action/analyze-email-upload` | `multipart/form-data` file | Browser .eml upload |
| `POST` | `/api/action/analyze-email-raw` | `{ "raw": "...", "name": "..." }` | Pasted email source |

### Settings

| Method | Endpoint | Body | Description |
|---|---|---|---|
| `POST` | `/api/settings/voice` | `{ "enabled": true }` | Toggle Vosk microphone |

### Example response shapes

**IP analysis success:**
```json
{
  "success": true,
  "ip": "1.2.3.4",
  "abuseConfidenceScore": 87,
  "countryCode": "RU",
  "domain": "example.com",
  "totalReports": 42,
  "verdict": "HIGH RISK",
  "message": "1.2.3.4 -> HIGH RISK (87% abuse, RU, example.com)"
}
```

**File audit success:**
```json
{
  "success": true,
  "path": "C:\\Users\\test.exe",
  "sha256": "abc123...",
  "virusTotal": {
    "found": true,
    "malicious": 5,
    "suspicious": 1,
    "totalEngines": 72,
    "verdict": "HIGH RISK"
  },
  "message": "SHA-256 of test.exe: abc123... | VirusTotal: 5 malicious..."
}
```

**Email analysis success:**
```json
{
  "success": true,
  "riskScore": 78,
  "verdict": "HIGH RISK",
  "authResults": { "spf": "fail", "dkim": "none", "dmarc": "fail" },
  "signals": ["DMARC authentication FAILED", "..."],
  "message": "sample_phish.eml -> HIGH RISK (score 78, DMARC fail, 6 signal(s))"
}
```

---

## Generated artifacts

| File | Created by | Contents |
|---|---|---|
| `jarvis_siem.log` | Every session | Timestamped operational log (`[JARVIS_CORE]`) |
| `incident_triage_YYYYMMDD_HHMMSS.txt` | Code Red / option 9 | Process list + socket table at time of incident |

These files accumulate in the project root. Review and archive them as part of
your incident-response workflow.

---

## Security model & limitations

### What JARVIS protects

- API keys stay in `.env` (not in source code).
- All actions are logged for auditability.
- Forensic capture happens **before** destructive containment.
- Voice recognition uses a restricted grammar (limited command surface).
- Code Red preserves Explorer, terminals, and the JARVIS process itself.

### Known limitations

| Limitation | Detail |
|---|---|
| Local-only file audit | Web UI requires a server-side path; no drag-and-drop file upload for binaries |
| VT hash lookup only | Unknown files won't have VT data until someone else submits them |
| Email heuristics ≠ proof | Scoring is rule-based, not ML; false positives/negatives are possible |
| Socket IDS is point-in-time | Not a continuous IDS agent; run manually or via voice/status polling |
| Admin privileges | Full network socket visiblity may require elevated permissions |
| Single-host scope | Designed for the machine running the backend, not remote fleet management |
| Dev CORS | API allows `localhost:5173` — tighten for production deployment |

### Network requirements

| Feature | Needs internet? |
|---|---|
| CLI menu (options 1, 2, 4, 9) | No (except VT lookup if key set) |
| AbuseIPDB lookup | Yes |
| VirusTotal lookup | Yes |
| Voice (Vosk) | No (fully offline after model download) |
| Web dashboard | No (localhost only) |

---

## Safety warning

**Incident response (option 9 / Code Red) is destructive to your interactive session.**

It will:
1. Write a forensic triage report.
2. Force-close open applications and browsers.
3. Lock your screen.

It will **not** disconnect your network. Test in a controlled environment first.
On Linux/macOS, containment uses best-effort commands that may vary by distro.

The web UI asks for confirmation; the CLI asks `[Y/N]`. Do not trigger Code Red
on a machine you are actively using for unrelated work.

---

## Quick reference card

```
┌─────────────────────────────────────────────────────────────┐
│  JARVIS Quick Start                                         │
├─────────────────────────────────────────────────────────────┤
│  CLI:        python jarvis.py                               │
│  Web:        .\start.ps1   (or uvicorn + npm run dev)       │
│  Dashboard:  http://localhost:5173                            │
│  API:        http://127.0.0.1:8000                          │
│  Secrets:    .env  (ABUSEIPDB + VIRUSTOTAL keys)            │
│  Logs:       jarvis_siem.log                                │
│  Test email: sample_phish.eml                               │
└─────────────────────────────────────────────────────────────┘
```
