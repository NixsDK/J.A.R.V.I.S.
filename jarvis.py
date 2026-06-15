"""
J.A.R.V.I.S. - Joint Automated Response & Vulnerability Inspection System
=========================================================================

A professional, terminal-based (CLI) defensive-security toolkit. This is the
non-voice evolution of the JARVIS project: all interaction happens through a
menu and `input()`, and every output is printed as clean formatted text.

Capabilities
------------
    1. Network socket IDS   -> flag established connections on high-risk ports
    2. File hash audit       -> stream a file into a SHA-256 fingerprint
    3. IP threat intel       -> AbuseIPDB reputation lookup (.env API key)
    4. Email (.eml) analyzer -> 4-tier phishing triage (auth, URLs, identity, keywords)
    9. Incident response     -> forensic snapshot, then host lockdown
    0. Exit

Security hygiene
----------------
    * The AbuseIPDB key is read from a local .env file, never hardcoded.
    * Every action is written to `jarvis_siem.log` in a SIEM-style format so
      the session leaves a complete, auditable trail.

Run with:  python jarvis.py
"""

import os
import re
import sys
import json
import time
import queue
import hashlib
import logging
import platform
import threading
import subprocess
from collections import deque
from datetime import datetime
from difflib import SequenceMatcher
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html import unescape
from urllib.parse import urlparse

try:
    import psutil
    import requests
    from dotenv import load_dotenv
except ImportError as exc:  # pragma: no cover - environment guard
    missing = getattr(exc, "name", str(exc))
    print(f"[FATAL] Missing dependency: {missing}")
    print("        Install everything with:  pip install -r requirements.txt")
    sys.exit(1)

# --- Optional voice stack --------------------------------------------------
# Voice (offline speech recognition + speech synthesis) is OPTIONAL. The core
# CLI tool works without it; if these packages or the model are missing, the
# mic simply stays unavailable instead of crashing the program.
try:
    import pyaudio
    import pyttsx3
    from vosk import Model, KaldiRecognizer
    VOICE_AVAILABLE = True
except Exception:  # pragma: no cover - optional feature
    pyaudio = None
    pyttsx3 = None
    Model = KaldiRecognizer = None
    VOICE_AVAILABLE = False

# Load environment variables (e.g. the AbuseIPDB key) from a local .env file.
load_dotenv()


# ===========================================================================
#  CONFIGURATION
# ===========================================================================

# Structured SIEM-style log file written alongside the script.
SIEM_LOG_FILE = "jarvis_siem.log"
LOG_FORMAT = "%(asctime)s [%(levelname)s] [JARVIS_CORE] %(message)s"

# --- Voice engine configuration (optional) --------------------------------
# Vosk's English models expect 16 kHz mono 16-bit PCM audio.
MODEL_PATH = "./model"
SAMPLE_RATE = 16000
CHANNELS = 1
FRAMES_PER_BUFFER = 8000
# Restricted recognition grammar -> only these words are ever emitted, which
# keeps voice-command accuracy high and the command surface tight.
ALLOWED_WORDS = [
    "jarvis", "code", "red", "scan", "network", "status", "check",
    "stand", "down", "stop", "[unk]",
]

# --- AbuseIPDB threat-intel configuration ---------------------------------
ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"
API_KEY = os.getenv("ABUSEIPDB_API_KEY")

# --- VirusTotal file-hash lookup ------------------------------------------
VIRUSTOTAL_URL = "https://www.virustotal.com/api/v3/files"
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")

# --- High-risk ports (network IDS) ----------------------------------------
#   4444  -> Metasploit Meterpreter default handler
#   1337  -> "leet" port, common backdoor / reverse-shell convention
#   31337 -> Back Orifice and other classic trojans
#   23    -> Telnet (cleartext remote access, heavily targeted by IoT malware)
#   3389  -> RDP (Remote Desktop), a top ransomware entry vector
#   5900  -> VNC (remote desktop, often left unauthenticated)
HIGH_RISK_PORTS = {4444, 1337, 31337, 23, 3389, 5900}

# --- Incident-response lockdown safelist (Windows) ------------------------
# Code Red closes every application that owns a visible window, EXCEPT these
# process names. We protect the OS shell (explorer), terminals/shells, the
# Python process running JARVIS itself, and the code editors so the operator
# is not locked out of their tooling mid-response. Remove the editors here if
# you want a stricter "close absolutely everything" lockdown.
LOCKDOWN_SAFELIST = {
    "explorer",        # Windows shell (desktop + taskbar) - never kill
    "powershell", "pwsh", "cmd", "WindowsTerminal", "OpenConsole", "conhost",
    "python", "pythonw", "py",  # the JARVIS runtime / uvicorn
    "Cursor", "Code",  # editors (remove for a stricter lockdown)
    "SystemSettings", "TextInputHost", "ApplicationFrameHost",
}

# --- Email phishing heuristics (tiered / weighted) ------------------------
# High-weight lures are rare in benign mail; low-weight terms need other signals.
HIGH_WEIGHT_KEYWORDS = {
    "wire transfer", "gift card", "bitcoin", "confirm your password",
    "social security", "ssn", "routing number", "seed phrase", "crypto wallet",
    "account suspended", "unusual activity", "unauthorized access",
}
LOW_WEIGHT_KEYWORDS = {
    "invoice", "urgent", "password", "suspended", "verify your account",
    "click here", "bank", "login", "credentials", "act now", "limited time",
    "confirm your", "payment due", "overdue", "refund",
}
SUBJECT_KEYWORDS = [
    "urgent", "immediate", "action required", "suspended", "verify",
    "security alert", "unauthorized", "final notice", "overdue", "invoice",
    "payment", "account locked", "confirm",
]
# Brands commonly impersonated; used for display-name + lookalike checks.
KNOWN_BRANDS = [
    "paypal", "microsoft", "google", "apple", "amazon", "netflix", "docusign",
    "chase", "wellsfargo", "bankofamerica", "fedex", "ups", "usps", "irs",
    "linkedin", "facebook", "instagram", "dropbox", "zoom", "stripe",
]
FREE_MAIL_DOMAINS = {
    "gmail.com", "googlemail.com", "yahoo.com", "hotmail.com", "outlook.com",
    "live.com", "aol.com", "icloud.com", "protonmail.com", "mail.com",
}
URL_SHORTENER_HOSTS = {
    "bit.ly", "t.co", "tinyurl.com", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at",
}
DANGEROUS_ATTACHMENTS = {
    ".exe", ".scr", ".bat", ".cmd", ".js", ".vbs", ".msi", ".hta", ".ps1",
    ".jar", ".com", ".pif", ".lnk",
}
# Homoglyph normalisation map for lookalike domain detection.
_DOMAIN_CONFUSABLES = str.maketrans({
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t",
})


# ===========================================================================
#  IN-MEMORY LOG HANDLER (feeds the optional web terminal panel)
# ===========================================================================

class _BufferLogHandler(logging.Handler):
    """Appends formatted log records to a bounded deque for the web UI to poll."""

    def __init__(self, buffer):
        super().__init__()
        self._buffer = buffer

    def emit(self, record):
        try:
            self._buffer.append(self.format(record))
        except Exception:  # pragma: no cover - logging must never crash callers
            pass


# ===========================================================================
#  CORE TOOLKIT CLASS
# ===========================================================================

class CyberJarvis:
    """Security toolkit usable from the CLI menu and the optional web API.

    Each capability has a core method that performs the work, logs to the SIEM,
    and (for the API) returns a structured dict. The CLI wrappers print the same
    information as clean terminal text.
    """

    def __init__(self, voice_enabled=False):
        self.os_name = platform.system()  # 'Windows', 'Darwin', or 'Linux'
        self.voice_enabled = False

        # --- Optional voice state ---------------------------------------
        self._voice_running = False
        self._voice_lock = threading.Lock()  # guards start/stop transitions
        self._voice_threads = []
        self._audio_queue = queue.Queue()
        self.model = None
        self.recognizer = None
        self._pyaudio = None
        self._stream = None
        # TTS worker is created lazily the first time voice is enabled, so the
        # CLI tool never spins up an audio engine it doesn't need.
        self._tts_queue = None
        self._tts_thread = None

        self._setup_logging()
        self.logger.info("JARVIS session started on %s.", self.os_name)

        if voice_enabled:
            self.start_voice()

    # ----------------------------------------------------------------------
    #  LOGGING / SIEM SETUP
    # ----------------------------------------------------------------------

    def _setup_logging(self):
        """Configure SIEM-style logging to both console-file and disk.

        The file handler appends to `jarvis_siem.log` so the forensic history
        survives across sessions; the format follows SIEM conventions
        (timestamp, severity, source component).
        """
        self.logger = logging.getLogger("JARVIS_CORE")
        self.logger.setLevel(logging.INFO)
        self.logger.handlers.clear()
        self.logger.propagate = False

        formatter = logging.Formatter(LOG_FORMAT)
        file_handler = logging.FileHandler(SIEM_LOG_FILE, encoding="utf-8")
        file_handler.setFormatter(formatter)
        self.logger.addHandler(file_handler)

        # In-memory ring buffer so the optional web UI can poll recent log lines.
        self._log_buffer = deque(maxlen=300)
        buffer_handler = _BufferLogHandler(self._log_buffer)
        buffer_handler.setFormatter(formatter)
        self.logger.addHandler(buffer_handler)

    def get_logs(self, limit=100):
        """Return the most recent log lines (used by the web terminal panel)."""
        return list(self._log_buffer)[-limit:]

    # ----------------------------------------------------------------------
    #  WEB-API COMPATIBILITY (status + voice stubs)
    # ----------------------------------------------------------------------

    def get_status(self):
        """Structured system + network snapshot for the web dashboard/HUD."""
        connections, flagged = [], []
        try:
            for conn in psutil.net_connections(kind="inet"):
                if conn.status != psutil.CONN_ESTABLISHED:
                    continue
                laddr = f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else "-"
                raddr = f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else "-"
                ports = {p for p in (
                    conn.laddr.port if conn.laddr else None,
                    conn.raddr.port if conn.raddr else None,
                ) if p is not None}
                risky = bool(HIGH_RISK_PORTS.intersection(ports))
                entry = {"local": laddr, "remote": raddr, "pid": conn.pid, "risky": risky}
                connections.append(entry)
                if risky:
                    flagged.append(entry)
        except (psutil.AccessDenied, PermissionError):
            self.logger.debug("Insufficient privileges to read connection table.")

        try:
            cpu = psutil.cpu_percent(interval=None)
            mem = psutil.virtual_memory().percent
        except Exception:
            cpu = mem = None

        return {
            "online": True,
            "voice_enabled": self.voice_enabled,
            "os": self.os_name,
            "cpu_percent": cpu,
            "memory_percent": mem,
            "monitored_ports": sorted(HIGH_RISK_PORTS),
            "established_count": len(connections),
            "flagged_count": len(flagged),
            "connections": connections,
            "threat_level": "CRITICAL" if flagged else "NOMINAL",
        }

    # ----------------------------------------------------------------------
    #  OPTIONAL VOICE ENGINE (offline STT via Vosk + TTS via pyttsx3)
    # ----------------------------------------------------------------------

    def _ensure_tts(self):
        """Start the single-consumer TTS worker thread once.

        pyttsx3 (SAPI5/COM on Windows) is not thread-safe, so all speech is
        funnelled through one worker that both creates and drives the engine.
        """
        if self._tts_thread is not None or not VOICE_AVAILABLE:
            return
        self._tts_queue = queue.Queue()
        self._tts_thread = threading.Thread(target=self._tts_worker, daemon=True)
        self._tts_thread.start()

    def _tts_worker(self):
        try:
            engine = pyttsx3.init()
            engine.setProperty("rate", 175)
            engine.setProperty("volume", 1.0)
        except Exception as err:  # pragma: no cover - audio device dependent
            self.logger.error("TTS engine init failed (text-only): %s", err)
            return
        while True:
            text = self._tts_queue.get()
            if text is None:
                break
            try:
                engine.say(text)
                engine.runAndWait()
            except Exception as err:  # pragma: no cover - defensive
                self.logger.error("TTS playback error: %s", err)

    def speak(self, text):
        """Log a line and (if voice is up) queue it for speech, non-blocking."""
        self.logger.info("JARVIS: %s", text)
        q = self._tts_queue
        if q is not None:
            try:
                q.put_nowait(text)
            except Exception:  # pragma: no cover
                pass

    def _load_vosk_model(self):
        """Load the Vosk model + recogniser once. Returns True on success."""
        if self.recognizer is not None:
            return True
        if not VOICE_AVAILABLE:
            self.logger.error("Voice packages not installed; microphone unavailable.")
            return False
        if not os.path.isdir(MODEL_PATH):
            self.logger.error("Vosk model not found at '%s'; microphone unavailable.", MODEL_PATH)
            return False
        self.logger.info("Loading Vosk model from %s ...", MODEL_PATH)
        self.model = Model(MODEL_PATH)
        self.recognizer = KaldiRecognizer(self.model, SAMPLE_RATE, json.dumps(ALLOWED_WORDS))
        self.recognizer.SetWords(True)
        return True

    def start_voice(self):
        """Open the mic and start the capture + recognition threads.

        Idempotent and thread-safe so the /api/settings/voice toggle can call it
        repeatedly. Returns True if voice is active afterwards.
        """
        with self._voice_lock:
            if self._voice_running:
                return True
            if not self._load_vosk_model():
                self.voice_enabled = False
                return False
            try:
                self._pyaudio = pyaudio.PyAudio()
                self._stream = self._pyaudio.open(
                    format=pyaudio.paInt16, channels=CHANNELS, rate=SAMPLE_RATE,
                    input=True, frames_per_buffer=FRAMES_PER_BUFFER,
                )
            except Exception as err:
                self.logger.error("Could not open microphone stream: %s", err)
                self.voice_enabled = False
                return False

            self._ensure_tts()
            self._audio_queue = queue.Queue()  # drop any stale audio
            self._voice_running = True
            self.voice_enabled = True
            self._voice_threads = [
                threading.Thread(target=self._audio_capture_loop, daemon=True),
                threading.Thread(target=self._recognition_loop, daemon=True),
            ]
            for thread in self._voice_threads:
                thread.start()

            self.logger.info("Voice mode ENABLED. Microphone is now live.")
            self.speak("Voice interface online. Awaiting your command.")
            return True

    def stop_voice(self):
        """Stop the mic threads and release the audio stream."""
        with self._voice_lock:
            if not self._voice_running:
                self.voice_enabled = False
                return False
            self._voice_running = False
            self.voice_enabled = False
            for thread in self._voice_threads:
                # Don't join the calling thread (a voice command can trigger this).
                if thread is not threading.current_thread():
                    thread.join(timeout=2.0)
            self._voice_threads = []
            try:
                if self._stream is not None:
                    self._stream.stop_stream()
                    self._stream.close()
                if self._pyaudio is not None:
                    self._pyaudio.terminate()
            except Exception as err:  # pragma: no cover - defensive
                self.logger.error("Error closing microphone stream: %s", err)
            finally:
                self._stream = None
                self._pyaudio = None
            self.logger.info("Voice mode DISABLED. Microphone released.")
            return True

    def _audio_capture_loop(self):
        """Background thread: read raw mic frames into the audio queue."""
        while self._voice_running:
            try:
                data = self._stream.read(FRAMES_PER_BUFFER, exception_on_overflow=False)
                self._audio_queue.put(data)
            except (IOError, OSError) as err:
                self.logger.error("Audio stream read error (recovering): %s", err)
                time.sleep(0.1)
            except Exception as err:  # pragma: no cover - defensive
                self.logger.error("Unexpected audio capture error: %s", err)
                time.sleep(0.1)

    def _recognition_loop(self):
        """Background thread: turn recognised speech into commands."""
        while self._voice_running:
            try:
                data = self._audio_queue.get(timeout=0.5)
            except queue.Empty:
                continue
            try:
                if self.recognizer.AcceptWaveform(data):
                    result = json.loads(self.recognizer.Result())
                    self.process_command(result.get("text", ""))
            except Exception as err:
                self.logger.error("Recognizer error (recovering): %s", err)

    def process_command(self, text):
        """Map a recognised utterance to a security action."""
        text = (text or "").lower().strip()
        if not text:
            return
        self.logger.info("VOICE HEARD: %s", text)

        if "code red" in text:
            self.execute_code_red()
        elif "scan network" in text or "network" in text:
            self.speak("Scanning network sockets.")
            self.monitor_network()
        elif "status" in text:
            status = self.get_status()
            self.speak(
                f"Threat level {status['threat_level']}. "
                f"{status['established_count']} established connections."
            )
        elif "stand down" in text or "stop" in text:
            self.speak("Disabling the voice interface.")
            # Stop from a helper thread so we never join the recognition thread
            # from within itself.
            threading.Thread(target=self.stop_voice, daemon=True).start()
        elif "jarvis" in text:
            self.speak("Yes. I am listening.")

    # ----------------------------------------------------------------------
    #  SMALL PRINT HELPERS (clean terminal formatting)
    # ----------------------------------------------------------------------

    @staticmethod
    def _section(title):
        """Print a titled section divider."""
        print("\n" + "=" * 64)
        print(f"  {title}")
        print("=" * 64)

    @staticmethod
    def _info(label, value):
        """Print an aligned label/value pair."""
        print(f"  {label:<18}: {value}")

    def _spoken_result(self, result, spoken=None):
        """Speak a result and return it unchanged.

        `spoken` overrides what is voiced (defaults to the result's message).
        speak() always logs a cyan 'JARVIS:' line and, when voice is enabled,
        also says it aloud - so analysis results both talk and stand out in the
        web terminal regardless of mic state.
        """
        text = spoken if spoken is not None else result.get("message")
        if text:
            self.speak(text)
        return result

    # ----------------------------------------------------------------------
    #  OPTION 1: NETWORK SOCKET IDS
    # ----------------------------------------------------------------------

    def monitor_network(self):
        """Scan active connections once and report high-risk established sockets.

        Cybersecurity rationale: an ESTABLISHED connection on a port like 4444
        (Meterpreter) or 3389 (RDP) can indicate an active backdoor, reverse
        shell, or exposed remote-access service.
        """
        self._section("NETWORK SOCKET IDS - High-Risk Connection Scan")
        self.logger.info("IDS scan initiated.")

        try:
            connections = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, PermissionError):
            print("  [!] Insufficient privileges to read the connection table.")
            print("      Try running this terminal as Administrator.")
            self.logger.error("IDS scan failed: access denied to connection table.")
            return
        except Exception as err:  # pragma: no cover - defensive
            print(f"  [!] Connection scan failed: {err}")
            self.logger.error("IDS scan failed: %s", err)
            return

        flagged = []
        for conn in connections:
            if conn.status != psutil.CONN_ESTABLISHED:
                continue
            local_port = conn.laddr.port if conn.laddr else None
            remote_port = conn.raddr.port if conn.raddr else None
            ports = {p for p in (local_port, remote_port) if p is not None}
            risk = HIGH_RISK_PORTS.intersection(ports)
            if not risk:
                continue
            flagged.append({
                "port": sorted(risk)[0],
                "local": f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else "-",
                "remote": f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else "-",
                "pid": conn.pid,
            })

        if not flagged:
            print("  No established connections on high-risk ports. System nominal.")
            self.logger.info("IDS scan complete: 0 high-risk connections.")
            self.speak("Network scan complete. No high-risk connections. System nominal.")
            return

        # Clean fixed-width table.
        print(f"  {'PORT':<7}{'LOCAL':<24}{'REMOTE':<24}{'PID'}")
        print("  " + "-" * 60)
        for row in flagged:
            print(f"  {row['port']:<7}{row['local']:<24}{row['remote']:<24}{row['pid']}")
        print()
        print(f"  [!] {len(flagged)} HIGH-RISK connection(s) detected.")
        self.logger.warning("IDS scan complete: %d high-risk connections flagged.", len(flagged))
        self.speak(
            f"Warning. Network scan found {len(flagged)} high-risk connection"
            f"{'s' if len(flagged) != 1 else ''}."
        )

    # ----------------------------------------------------------------------
    #  OPTION 2: FILE HASH AUDIT
    # ----------------------------------------------------------------------

    @staticmethod
    def _hash_file(path, chunk_size=65536):
        """Stream a file into a SHA-256 digest in fixed-size chunks.

        Reading in 64 KB chunks keeps memory flat even for very large files.
        Returns (hexdigest, None) on success or (None, error_message) on failure.
        """
        sha256 = hashlib.sha256()
        try:
            with open(path, "rb") as handle:
                for chunk in iter(lambda: handle.read(chunk_size), b""):
                    sha256.update(chunk)
        except PermissionError:
            return None, "Permission denied. The file may be locked by the system."
        except (IsADirectoryError, OSError) as err:
            return None, f"Could not read file: {err}"
        return sha256.hexdigest(), None

    def _lookup_virustotal(self, sha256):
        """Query VirusTotal for an existing SHA-256 report. Returns a result dict."""
        if not VIRUSTOTAL_API_KEY:
            return {
                "success": False,
                "message": "VirusTotal lookup skipped. No VIRUSTOTAL_API_KEY in .env.",
            }

        headers = {"x-apikey": VIRUSTOTAL_API_KEY, "Accept": "application/json"}
        url = f"{VIRUSTOTAL_URL}/{sha256}"

        try:
            response = requests.get(url, headers=headers, timeout=(15, 30))
            if response.status_code == 404:
                self.logger.info("VIRUSTOTAL hash not in database: %s", sha256)
                return {
                    "success": True,
                    "found": False,
                    "message": "Hash computed. Signature not yet known to VirusTotal.",
                }
            response.raise_for_status()
            attrs = response.json().get("data", {}).get("attributes", {})
        except requests.HTTPError as err:
            status = err.response.status_code if err.response is not None else None
            self.logger.error("VIRUSTOTAL HTTP %s for %s: %s", status, sha256, err)
            if status == 401:
                msg = "VirusTotal rejected the API key. Check VIRUSTOTAL_API_KEY in your .env file."
            elif status == 429:
                msg = "VirusTotal rate limit exceeded. Free tier allows 4 lookups per minute."
            else:
                msg = f"VirusTotal returned HTTP error {status}."
            return {"success": False, "message": msg}
        except requests.Timeout:
            self.logger.error("VIRUSTOTAL timeout for %s.", sha256)
            return {
                "success": False,
                "message": (
                    "VirusTotal lookup timed out. Check internet, DNS, VPN, or firewall "
                    "blocking https://www.virustotal.com."
                ),
            }
        except requests.ConnectionError as err:
            self.logger.error("VIRUSTOTAL connection failed for %s: %s", sha256, err)
            return {
                "success": False,
                "message": "Cannot connect to VirusTotal. See jarvis_siem.log for details.",
            }
        except (requests.RequestException, ValueError) as err:
            self.logger.error("VIRUSTOTAL request failed for %s: %s", sha256, err)
            return {
                "success": False,
                "message": "VirusTotal lookup failed. See jarvis_siem.log for details.",
            }

        stats = attrs.get("last_analysis_stats") or {}
        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        harmless = int(stats.get("harmless", 0))
        undetected = int(stats.get("undetected", 0))
        total = malicious + suspicious + harmless + undetected

        if malicious >= 3 or (total and malicious / total >= 0.15):
            verdict = "HIGH RISK"
        elif malicious >= 1 or suspicious >= 2:
            verdict = "SUSPICIOUS"
        else:
            verdict = "CLEAN"

        self.logger.info(
            "VIRUSTOTAL sha256=%s malicious=%s suspicious=%s verdict=%s",
            sha256, malicious, suspicious, verdict,
        )
        return {
            "success": True,
            "found": True,
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
            "undetected": undetected,
            "totalEngines": total,
            "verdict": verdict,
            "message": (
                f"VirusTotal: {malicious} malicious, {suspicious} suspicious "
                f"({verdict}) across {total} engines."
            ),
        }

    def analyze_path(self, raw_path):
        """Core SHA-256 audit. Logs and returns a structured dict (no printing)."""
        path = (raw_path or "").strip().strip('"').strip("'")

        if not path or not os.path.exists(path) or not os.path.isfile(path):
            self.logger.warning("FILE_AUDIT invalid path: %r", path)
            return self._spoken_result({"success": False, "path": path,
                    "message": "The path does not point to a valid local file."})

        sha256, error = self._hash_file(path)
        if error:
            self.logger.error("FILE_AUDIT failed for %s: %s", path, error)
            return self._spoken_result({"success": False, "path": path, "message": error})

        try:
            size = os.path.getsize(path)
        except OSError:
            size = None

        self.logger.info("FILE_AUDIT path=%s sha256=%s", path, sha256)
        basename = os.path.basename(path)
        vt = self._lookup_virustotal(sha256)

        result = {
            "success": True,
            "path": path,
            "size": size,
            "sha256": sha256,
            "message": f"SHA-256 of {basename}: {sha256}",
        }

        if vt.get("success"):
            result["virusTotal"] = {k: vt[k] for k in vt if k not in ("success", "message")}
            if vt.get("message"):
                result["message"] = f"{result['message']} | {vt['message']}"
            if vt.get("found"):
                verdict = vt.get("verdict", "UNKNOWN")
                malicious = vt.get("malicious", 0)
                total = vt.get("totalEngines", 0)
                spoken = (
                    f"Sir, the file {basename} was hashed. VirusTotal reports "
                    f"{malicious} malicious detections across {total} engines. "
                    f"Verdict: {verdict}."
                )
            else:
                spoken = (
                    f"Sir, the file {basename} has been hashed. The signature is logged "
                    f"to your SIEM. It is not yet known to VirusTotal."
                )
        elif VIRUSTOTAL_API_KEY:
            result["virusTotal"] = {"error": vt.get("message")}
            result["message"] = f"{result['message']} | {vt['message']}"
            spoken = (
                f"Sir, the file {basename} has been hashed, but VirusTotal lookup failed. "
                f"See the terminal for details."
            )
        else:
            spoken = (
                f"Sir, the file {basename} has been hashed. The signature is logged to your "
                f"SIEM. Add VIRUSTOTAL_API_KEY to .env to enable reputation lookup."
            )

        return self._spoken_result(result, spoken=spoken)

    def file_hash_audit(self, raw_path):
        """CLI wrapper: run analyze_path and print + log the signature."""
        self._section("FILE HASH AUDIT - SHA-256 Fingerprint")
        res = self.analyze_path(raw_path)
        if not res["success"]:
            print(f"  [!] {res['message']}")
            return
        self._info("File", res["path"])
        self._info("Size (bytes)", res["size"] if res["size"] is not None else "unknown")
        self._info("SHA-256", res["sha256"])
        vt = res.get("virusTotal") or {}
        if vt.get("found"):
            self._info("VirusTotal verdict", vt.get("verdict", "UNKNOWN"))
            self._info("Malicious / Suspicious", f"{vt.get('malicious', 0)} / {vt.get('suspicious', 0)}")
            self._info("Engines scanned", vt.get("totalEngines", 0))
        elif vt.get("error"):
            print(f"\n  [!] VirusTotal: {vt['error']}")
        elif not VIRUSTOTAL_API_KEY:
            print("\n  Signature logged to SIEM. Add VIRUSTOTAL_API_KEY to .env for reputation lookup.")
        else:
            print("\n  Signature logged to SIEM. Hash not yet known to VirusTotal.")

    # ----------------------------------------------------------------------
    #  OPTION 3: IP THREAT INTELLIGENCE
    # ----------------------------------------------------------------------

    @staticmethod
    def _extract_ipv4(text):
        """Extract the first valid IPv4 address found anywhere in `text`.

        Handles bare IPs, CIDR ranges ("217.195.48.0/20"), "ip:port", or an
        address embedded in a log line. Validates each octet (0-255).
        """
        if not text:
            return None
        for candidate in re.findall(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", text):
            if all(0 <= int(o) <= 255 for o in candidate.split(".")):
                return candidate
        return None

    def analyze_ip(self, raw_input):
        """Core AbuseIPDB lookup. Logs and returns a structured dict.

        Used by both the CLI (`query_ip`) and the web API. Never prints, so it
        is safe to call from a server request handler.
        """
        ip_address = self._extract_ipv4(raw_input or "")

        if not ip_address:
            self.logger.warning("THREAT_INTEL invalid input: %r", raw_input)
            return self._spoken_result({"success": False, "ip": None,
                    "message": "No valid IP address was provided."})

        if not API_KEY:
            self.logger.warning("THREAT_INTEL skipped (no API key) for %s.", ip_address)
            return self._spoken_result({"success": False, "ip": ip_address,
                    "message": "Threat intelligence is offline. No API key is configured."})

        self.speak(f"Analyzing target {ip_address}. Querying threat intelligence.")
        headers = {"Accept": "application/json", "Key": API_KEY}
        params = {"ipAddress": ip_address, "maxAgeInDays": 90}

        try:
            # (connect_timeout, read_timeout) — connect often fails first when DNS/firewall blocks.
            response = requests.get(
                ABUSEIPDB_URL, headers=headers, params=params, timeout=(15, 30)
            )
            response.raise_for_status()
            data = response.json().get("data", {})
        except requests.HTTPError as err:
            status = err.response.status_code if err.response is not None else None
            self.logger.error("THREAT_INTEL HTTP %s for %s: %s", status, ip_address, err)
            if status == 401:
                msg = "Threat intelligence rejected the API key. Check ABUSEIPDB_API_KEY in your .env file."
            elif status == 429:
                msg = "Threat intelligence rate limit exceeded. Wait a minute and try again."
            else:
                msg = f"Threat intelligence returned HTTP error {status}."
            return self._spoken_result({"success": False, "ip": ip_address, "message": msg})
        except requests.Timeout:
            self.logger.error("THREAT_INTEL timeout for %s (cannot reach api.abuseipdb.com).", ip_address)
            return self._spoken_result({
                "success": False, "ip": ip_address,
                "message": (
                    "Threat intelligence lookup timed out. This PC cannot reach "
                    "api.abuseipdb.com — check internet, DNS, VPN, or firewall blocking HTTPS."
                ),
            })
        except requests.ConnectionError as err:
            self.logger.error("THREAT_INTEL connection failed for %s: %s", ip_address, err)
            return self._spoken_result({
                "success": False, "ip": ip_address,
                "message": (
                    "Cannot connect to AbuseIPDB. DNS or network may be blocking "
                    "api.abuseipdb.com. Try opening https://api.abuseipdb.com in a browser."
                ),
            })
        except requests.RequestException as err:
            self.logger.error("THREAT_INTEL request failed for %s: %s", ip_address, err)
            return self._spoken_result({"success": False, "ip": ip_address,
                    "message": "Threat intelligence lookup failed. See jarvis_siem.log for details."})
        except ValueError as err:
            self.logger.error("THREAT_INTEL parse error for %s: %s", ip_address, err)
            return self._spoken_result({"success": False, "ip": ip_address,
                    "message": "Received an unparseable response from threat intelligence."})

        score = data.get("abuseConfidenceScore", 0)
        country = data.get("countryCode") or "Unknown"
        domain = data.get("domain") or "Unknown"
        total_reports = data.get("totalReports", 0)

        if score >= 75:
            verdict = "HIGH RISK"
        elif score >= 25:
            verdict = "SUSPICIOUS"
        else:
            verdict = "CLEAN"

        self.logger.info(
            "THREAT_INTEL ip=%s country=%s score=%s domain=%s verdict=%s",
            ip_address, country, score, domain, verdict,
        )
        spoken = (
            f"Sir, the target {ip_address} is located in {country} with an abuse "
            f"confidence score of {score} percent. Verdict: {verdict}."
        )
        return self._spoken_result({
            "success": True,
            "ip": ip_address,
            "abuseConfidenceScore": score,
            "countryCode": country,
            "domain": domain,
            "totalReports": total_reports,
            "verdict": verdict,
            "message": f"{ip_address} -> {verdict} ({score}% abuse, {country}, {domain})",
        }, spoken=spoken)

    def query_ip(self, raw_input):
        """CLI wrapper: run analyze_ip and print the threat profile."""
        self._section("IP THREAT INTELLIGENCE - AbuseIPDB")
        ip_hint = self._extract_ipv4(raw_input or "")
        if ip_hint and ip_hint != (raw_input or "").strip():
            print(f"  [i] Extracted {ip_hint} from input '{raw_input.strip()}'.")
        if API_KEY and ip_hint:
            print(f"  Querying AbuseIPDB for {ip_hint} ...")

        res = self.analyze_ip(raw_input)
        if not res["success"]:
            print(f"  [!] {res['message']}")
            return

        self._info("IP Address", res["ip"])
        self._info("Country", res["countryCode"])
        self._info("Domain", res["domain"])
        self._info("Abuse Score", f"{res['abuseConfidenceScore']}%")
        self._info("Total Reports", res["totalReports"])
        self._info("Verdict", res["verdict"])

    # ----------------------------------------------------------------------
    #  OPTION 4: EMAIL (.eml) THREAT ANALYZER (4-tier)
    # ----------------------------------------------------------------------

    @staticmethod
    def _domain_of(address):
        """Return the lowercased domain part of an email address, or ''."""
        _, addr = parseaddr(address or "")
        if "@" in addr:
            return addr.rsplit("@", 1)[1].lower()
        return ""

    @staticmethod
    def _display_name_of(address):
        """Return the human-readable display name from a mailbox header."""
        name, _ = parseaddr(address or "")
        return (name or "").strip()

    @staticmethod
    def _normalize_domain(domain):
        """Fold common homoglyphs so paypa1 and paypal compare fairly."""
        return (domain or "").lower().translate(_DOMAIN_CONFUSABLES)

    @staticmethod
    def _domain_similarity(domain, brand):
        """Return 0.0-1.0 similarity between a domain label and a brand name."""
        label = domain.split(".")[0] if domain else ""
        return SequenceMatcher(None, CyberJarvis._normalize_domain(label), brand).ratio()

    @staticmethod
    def _get_header_blob(msg, name):
        """Concatenate all instances of a header (auth results may repeat)."""
        if hasattr(msg, "get_all"):
            parts = msg.get_all(name) or []
        elif msg.get(name):
            parts = [msg[name]]
        else:
            parts = []
        return " ".join(str(p) for p in parts).lower()

    @staticmethod
    def _parse_email_auth(msg):
        """Extract SPF / DKIM / DMARC verdicts from Authentication-Results headers."""
        blob = CyberJarvis._get_header_blob(msg, "Authentication-Results")
        blob += " " + CyberJarvis._get_header_blob(msg, "ARC-Authentication-Results")
        blob += " " + CyberJarvis._get_header_blob(msg, "Received-SPF")

        def _pick(pattern):
            match = re.search(pattern, blob)
            return match.group(1) if match else "none"

        dmarc = _pick(r"\bdmarc=(pass|fail|none|permerror|temperror)\b")
        if dmarc == "none":
            dmarc = _pick(r"\bdmarc-result=(pass|fail|none|permerror|temperror)\b")
        return {
            "spf": _pick(r"\bspf=(pass|fail|softfail|neutral|none|permerror|temperror)\b"),
            "dkim": _pick(r"\bdkim=(pass|fail|none|permerror|temperror)\b"),
            "dmarc": dmarc,
        }

    @staticmethod
    def _html_to_text(html):
        """Strip tags/scripts so keyword and URL scans work on HTML bodies."""
        text = re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", " ", html or "")
        text = re.sub(r"(?is)<[^>]+>", " ", text)
        text = unescape(text)
        return re.sub(r"\s+", " ", text).strip()

    @staticmethod
    def _collect_body_parts(msg):
        """Return (plain_text, html_raw) from all body parts."""
        plain_parts, html_parts = [], []
        if msg.is_multipart():
            for part in msg.walk():
                if part.get_content_maintype() == "multipart":
                    continue
                if part.get_content_disposition() == "attachment":
                    continue
                ctype = part.get_content_type()
                try:
                    payload = part.get_content()
                except Exception:
                    continue
                if ctype == "text/plain":
                    plain_parts.append(str(payload))
                elif ctype == "text/html":
                    html_parts.append(str(payload))
        else:
            try:
                payload = msg.get_content()
                if msg.get_content_type() == "text/html":
                    html_parts.append(str(payload))
                else:
                    plain_parts.append(str(payload))
            except Exception:
                pass
        plain = "\n".join(plain_parts)
        html = "\n".join(html_parts)
        if not plain and html:
            plain = CyberJarvis._html_to_text(html)
        return plain, html

    @staticmethod
    def _extract_urls(text):
        """Pull http(s) and www URLs from visible text."""
        found = re.findall(r"https?://[^\s<>\"')]+|www\.[^\s<>\"')]+", text or "", re.I)
        cleaned = []
        for url in found:
            url = url.rstrip(".,;:!?)]")
            if not url.lower().startswith(("http://", "https://")):
                url = "http://" + url
            cleaned.append(url)
        return list(dict.fromkeys(cleaned))  # preserve order, dedupe

    @staticmethod
    def _extract_href_pairs(html):
        """Return (anchor_text, href) pairs from HTML links."""
        pairs = []
        for href, inner in re.findall(
            r'(?is)<a[^>]+href=["\']([^"\']+)["\'][^>]*>(.*?)</a>', html or ""
        ):
            text = re.sub(r"<[^>]+>", " ", inner)
            text = unescape(re.sub(r"\s+", " ", text).strip())
            pairs.append((text, href))
        return pairs

    @staticmethod
    def _url_host(url):
        try:
            return urlparse(url).netloc.lower().split(":")[0]
        except Exception:
            return ""

    @staticmethod
    def _is_ip_host(host):
        return bool(re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host or ""))

    def _analyze_urls(self, urls, href_pairs):
        """Tier 2: flag suspicious links and return (score, flags)."""
        score, flags = 0, []
        if len(urls) > 8:
            score += 8
            flags.append(f"High link volume ({len(urls)} URLs)")

        for url in urls:
            host = self._url_host(url)
            if not host:
                continue
            if self._is_ip_host(host):
                score += 20
                flags.append(f"IP-based URL: {url}")
            if host in URL_SHORTENER_HOSTS:
                score += 12
                flags.append(f"URL shortener: {host}")
            if "@" in urlparse(url).netloc:
                score += 18
                flags.append(f"Credential-style @ in URL: {url}")

        for text, href in href_pairs:
            if not href or href.startswith(("mailto:", "#", "javascript:")):
                continue
            link_host = self._url_host(href if "://" in href else "http://" + href)
            text_lower = (text or "").lower()
            for brand in KNOWN_BRANDS:
                if brand in text_lower and link_host and brand not in link_host:
                    score += 22
                    flags.append(f"Link text mentions '{brand}' but href is {link_host}")
                    break

        return score, flags

    def _detect_lookalike(self, domain):
        """Tier 4: detect typosquat / homoglyph domains against known brands."""
        if not domain:
            return None, 0
        norm_label = self._normalize_domain(domain.split(".")[0])
        for brand in KNOWN_BRANDS:
            if brand in domain:
                continue  # legitimate substring (e.g. paypal.com)
            ratio = SequenceMatcher(None, norm_label, brand).ratio()
            if ratio >= 0.82 and abs(len(norm_label) - len(brand)) <= 2:
                return brand, 35
        return None, 0

    def _scan_attachments(self, msg):
        """Tier 4: flag dangerous attachment extensions."""
        score, flags = 0, []
        for part in msg.walk():
            if part.get_content_disposition() != "attachment":
                continue
            fname = (part.get_filename() or "").lower()
            if not fname:
                continue
            for ext in DANGEROUS_ATTACHMENTS:
                if fname.endswith(ext) or f"{ext}." in fname:
                    score += 30
                    flags.append(f"Dangerous attachment: {fname}")
                    break
        return score, flags

    def _score_keywords(self, subject, body_text, auth_passing):
        """Tier 1: weighted subject + body keyword scoring."""
        score, subject_hits, high_hits, low_hits = 0, [], [], []
        subject_lower = (subject or "").lower()
        body_lower = (body_text or "").lower()

        for kw in SUBJECT_KEYWORDS:
            if kw in subject_lower:
                subject_hits.append(kw)
        score += min(len(subject_hits) * 6, 18)

        for kw in HIGH_WEIGHT_KEYWORDS:
            if kw in body_lower:
                high_hits.append(kw)
        score += len(high_hits) * 10

        for kw in LOW_WEIGHT_KEYWORDS:
            if kw in body_lower:
                low_hits.append(kw)
        score += len(low_hits) * 3

        # Legitimate mail often passes SPF/DKIM/DMARC; soften keyword-only noise.
        if auth_passing and not high_hits:
            score = int(score * 0.45)

        return score, subject_hits, high_hits, low_hits

    def _email_verdict(self, risk_score, auth, critical_signals):
        """Map numeric risk + hard signals to CLEAN / SUSPICIOUS / HIGH RISK."""
        if critical_signals:
            return "HIGH RISK"
        if auth.get("dmarc") == "fail" and risk_score >= 20:
            return "HIGH RISK"
        if risk_score >= 55:
            return "HIGH RISK"
        if risk_score >= 22:
            return "SUSPICIOUS"
        return "CLEAN"

    def _analyze_message(self, msg, source_name):
        """Four-tier phishing analysis. Returns a structured dict; never prints."""
        from_hdr = str(msg["From"] or "")
        reply_to_hdr = str(msg["Reply-To"] or "")
        return_path_hdr = str(msg["Return-Path"] or msg["Sender"] or "")
        subject = str(msg["Subject"] or "(no subject)")

        from_domain = self._domain_of(from_hdr)
        reply_domain = self._domain_of(reply_to_hdr)
        return_domain = self._domain_of(return_path_hdr)
        display_name = self._display_name_of(from_hdr)

        signals = []
        critical_signals = []
        risk_score = 0

        # --- Tier 4: identity / envelope spoofing ----------------------------
        domain_mismatch = bool(reply_domain) and reply_domain != from_domain
        if domain_mismatch:
            risk_score += 25
            signals.append(f"Reply-To domain ({reply_domain}) != From ({from_domain})")
            critical_signals.append("reply-to-mismatch")

        if return_domain and return_domain != from_domain:
            risk_score += 20
            signals.append(f"Return-Path domain ({return_domain}) != From ({from_domain})")

        display_lower = display_name.lower()
        for brand in KNOWN_BRANDS:
            if brand in display_lower and from_domain in FREE_MAIL_DOMAINS:
                risk_score += 32
                signals.append(
                    f"Display name references '{brand}' but sender uses free mail ({from_domain})"
                )
                critical_signals.append("display-name-spoof")
                break

        lookalike_brand, lk_score = self._detect_lookalike(from_domain)
        if lookalike_brand:
            risk_score += lk_score
            signals.append(f"Lookalike domain: {from_domain} resembles '{lookalike_brand}'")
            critical_signals.append("lookalike-domain")

        # --- Tier 3: SPF / DKIM / DMARC --------------------------------------
        auth = self._parse_email_auth(msg)
        auth_passing = auth["spf"] == "pass" and auth["dkim"] == "pass" and auth["dmarc"] == "pass"

        if auth["dmarc"] == "fail":
            risk_score += 40
            signals.append("DMARC authentication FAILED")
            critical_signals.append("dmarc-fail")
        elif auth["dmarc"] == "none" and from_domain:
            risk_score += 5
            signals.append("DMARC not enforced (policy=none)")

        if auth["spf"] == "fail":
            risk_score += 25
            signals.append("SPF authentication FAILED")
        elif auth["spf"] == "softfail":
            risk_score += 12
            signals.append("SPF soft-fail")

        if auth["dkim"] == "fail":
            risk_score += 18
            signals.append("DKIM signature FAILED")

        # --- Body extraction (plain + HTML) ------------------------------------
        plain, html = self._collect_body_parts(msg)
        urls = self._extract_urls(plain + " " + html)
        href_pairs = self._extract_href_pairs(html)

        # --- Tier 2: URL / link heuristics -------------------------------------
        url_score, url_flags = self._analyze_urls(urls, href_pairs)
        risk_score += url_score
        signals.extend(url_flags)

        # --- Tier 1: subject + weighted keywords -----------------------------
        kw_score, subject_hits, high_hits, low_hits = self._score_keywords(
            subject, plain, auth_passing
        )
        risk_score += kw_score

        # --- Tier 4: attachments ---------------------------------------------
        att_score, att_flags = self._scan_attachments(msg)
        risk_score += att_score
        signals.extend(att_flags)
        if att_flags:
            critical_signals.append("dangerous-attachment")

        verdict = self._email_verdict(risk_score, auth, critical_signals)

        keyword_hits = high_hits + [f"{k} (low)" for k in low_hits]

        self.logger.info(
            "EMAIL_ANALYSIS source=%s score=%s verdict=%s auth=%s signals=%d",
            source_name, risk_score, verdict, auth, len(signals),
        )

        top_signals = signals[:4]
        spoken_extra = "; ".join(top_signals[:2]) if top_signals else "no major red flags"
        spoken = (
            f"Sir, email analysis complete. Risk score {risk_score}. "
            f"Verdict: {verdict}. {spoken_extra}."
        )
        return self._spoken_result({
            "success": True,
            "source": source_name,
            "from": from_hdr or "(missing)",
            "replyTo": reply_to_hdr or "(none)",
            "returnPath": return_path_hdr or "(none)",
            "subject": subject,
            "fromDomain": from_domain or "(none)",
            "replyToDomain": reply_domain or "(none)",
            "returnPathDomain": return_domain or "(none)",
            "displayName": display_name or "(none)",
            "domainMismatch": domain_mismatch,
            "lookalikeBrand": lookalike_brand,
            "authResults": auth,
            "riskScore": risk_score,
            "signals": signals,
            "urlFlags": url_flags,
            "subjectHits": subject_hits,
            "keywordHits": keyword_hits,
            "highKeywordHits": high_hits,
            "lowKeywordHits": low_hits,
            "urlCount": len(urls),
            "verdict": verdict,
            "message": (
                f"{source_name} -> {verdict} (score {risk_score}, "
                f"DMARC {auth['dmarc']}, {len(signals)} signal(s))"
            ),
        }, spoken=spoken)

    def analyze_email(self, file_path):
        """Analyze a local .eml file path. Returns a structured dict."""
        path = (file_path or "").strip().strip('"').strip("'")

        if not path or not os.path.exists(path) or not os.path.isfile(path):
            self.logger.warning("EMAIL_ANALYSIS invalid path: %r", path)
            return self._spoken_result({"success": False, "source": path,
                    "message": "The path does not point to a valid .eml file."})

        try:
            with open(path, "rb") as handle:
                msg = BytesParser(policy=policy.default).parse(handle)
        except Exception as err:
            self.logger.error("EMAIL_ANALYSIS parse failed for %s: %s", path, err)
            return self._spoken_result({"success": False, "source": path,
                    "message": f"Failed to parse the email file: {err}"})

        return self._analyze_message(msg, os.path.basename(path))

    def analyze_email_bytes(self, raw, source_name="uploaded.eml"):
        """Analyze raw email content (uploaded file bytes or pasted source).

        Accepts either bytes or a str. This is what powers the web UI's file
        upload and "paste raw email source" features, so you can triage emails
        downloaded from the internet (e.g. Gmail's "Show original") without
        needing them to sit at a server-side path.
        """
        if not raw:
            return self._spoken_result({"success": False, "source": source_name,
                    "message": "No email content was provided."})
        try:
            if isinstance(raw, str):
                raw = raw.encode("utf-8", errors="replace")
            msg = BytesParser(policy=policy.default).parsebytes(raw)
        except Exception as err:
            self.logger.error("EMAIL_ANALYSIS parse failed for %s: %s", source_name, err)
            return self._spoken_result({"success": False, "source": source_name,
                    "message": f"Failed to parse the email content: {err}"})

        return self._analyze_message(msg, source_name)

    def report_email(self, file_path):
        """CLI wrapper: run analyze_email and print the threat report."""
        self._section("EMAIL THREAT REPORT (.eml)")
        res = self.analyze_email(file_path)
        if not res["success"]:
            print(f"  [!] {res['message']}")
            return

        print("  -- Headers --")
        self._info("From", res["from"])
        self._info("Display Name", res.get("displayName", "(none)"))
        self._info("Reply-To", res["replyTo"])
        self._info("Return-Path", res.get("returnPath", "(none)"))
        self._info("Subject", res["subject"])
        print()
        print("  -- Authentication (SPF / DKIM / DMARC) --")
        auth = res.get("authResults", {})
        self._info("SPF", auth.get("spf", "none"))
        self._info("DKIM", auth.get("dkim", "none"))
        self._info("DMARC", auth.get("dmarc", "none"))
        print()
        print("  -- Analysis --")
        self._info("Risk Score", res.get("riskScore", 0))
        self._info("From Domain", res["fromDomain"])
        self._info("Domain Mismatch",
                   "YES  <-- possible spoofing" if res["domainMismatch"] else "no")
        if res.get("lookalikeBrand"):
            self._info("Lookalike Brand", res["lookalikeBrand"])
        self._info("Subject Flags",
                   ", ".join(res.get("subjectHits", [])) or "none")
        self._info("Body Keywords",
                   ", ".join(res["keywordHits"]) if res["keywordHits"] else "none")
        self._info("URLs Found", res.get("urlCount", 0))
        if res.get("urlFlags"):
            for flag in res["urlFlags"][:5]:
                print(f"    ! {flag}")
        if res.get("signals"):
            print("  -- Signals --")
            for sig in res["signals"][:8]:
                print(f"    * {sig}")
        print()
        print(f"  >> RISK VERDICT: {res['verdict']}")

    # ----------------------------------------------------------------------
    #  OPTION 9: INCIDENT RESPONSE (FORENSICS + LOCKDOWN)
    # ----------------------------------------------------------------------

    def _capture_forensic_snapshot(self):
        """Write a timestamped incident-triage report of the live host state.

        Containment destroys volatile evidence, so we snapshot running
        processes and the established socket table FIRST. Returns the report
        filename on success, or None on failure.
        """
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"incident_triage_{timestamp}.txt"
        print(f"  Capturing forensic snapshot -> {filename}")
        self.logger.info("Capturing forensic snapshot to %s", filename)

        try:
            with open(filename, "w", encoding="utf-8") as report:
                report.write("JARVIS INCIDENT TRIAGE REPORT\n")
                report.write(f"Generated: {datetime.now().isoformat()}\n")
                report.write(f"Host OS:   {self.os_name}\n")
                report.write("=" * 70 + "\n\n")

                report.write("=== RUNNING PROCESSES (pid / name / user) ===\n")
                proc_count = 0
                for proc in psutil.process_iter(["pid", "name", "username"]):
                    try:
                        info = proc.info
                        report.write(
                            f"PID {info.get('pid'):<8} "
                            f"{(info.get('name') or 'unknown'):<32} "
                            f"user={info.get('username') or 'unknown'}\n"
                        )
                        proc_count += 1
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        continue

                report.write("\n=== ESTABLISHED NETWORK CONNECTIONS ===\n")
                report.write(f"{'LOCAL':<26}{'REMOTE':<26}{'PID'}\n")
                conn_count = 0
                try:
                    for conn in psutil.net_connections(kind="inet"):
                        if conn.status != psutil.CONN_ESTABLISHED:
                            continue
                        laddr = f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else "-"
                        raddr = f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else "-"
                        report.write(f"{laddr:<26}{raddr:<26}{conn.pid}\n")
                        conn_count += 1
                except (psutil.AccessDenied, PermissionError):
                    report.write("[!] Insufficient privileges to read socket table.\n")

            print(f"  Snapshot complete: {proc_count} processes, {conn_count} connections.")
            self.logger.info(
                "Forensic snapshot complete: %s (%d processes, %d connections).",
                filename, proc_count, conn_count,
            )
            return filename
        except Exception as err:
            print(f"  [!] Forensic capture failed: {err}")
            self.logger.error("Forensic snapshot capture failed: %s", err)
            return None

    def _windows_close_apps_command(self):
        """Build a PowerShell command that force-closes every windowed app.

        It targets only processes that own a visible main window (i.e. things
        the user has open), and skips the LOCKDOWN_SAFELIST plus JARVIS's own
        PID so we never kill the OS shell, the terminal, or this tool itself.
        Windows Explorer is therefore left running.
        """
        safe = "','".join(sorted(LOCKDOWN_SAFELIST))
        ps = (
            f"$safe=@('{safe}'); "
            f"Get-Process | Where-Object {{ $_.MainWindowHandle -ne 0 "
            f"-and $_.Id -ne {os.getpid()} "
            f"-and $safe -notcontains $_.ProcessName }} | "
            f"Stop-Process -Force -ErrorAction SilentlyContinue"
        )
        return ["powershell", "-NoProfile", "-Command", ps]

    def _run_lockdown_commands(self):
        """Dispatch OS-specific containment: close apps + browsers, then lock.

        Order matters - the screen lock runs LAST so all app-closing happens
        first. Network is intentionally NOT cut here (the goal is to close open
        apps/browsers and lock, not to drop connectivity).
        """
        if self.os_name == "Windows":
            commands = [
                ("Closing all open applications (Explorer preserved)",
                 self._windows_close_apps_command()),
                ("Force-killing browsers",
                 ["taskkill", "/F", "/IM", "chrome.exe", "/IM", "msedge.exe",
                  "/IM", "firefox.exe", "/IM", "brave.exe", "/IM", "opera.exe"]),
                ("Locking workstation",
                 ["rundll32.exe", "user32.dll,LockWorkStation"]),
            ]
        elif self.os_name == "Darwin":
            commands = [
                ("Quitting all user apps",
                 ["osascript", "-e",
                  'tell application "System Events" to set quitapps to name of '
                  '(every process whose background only is false)']),
                ("Killing browsers", ["killall", "Google Chrome", "Safari"]),
                ("Locking display", ["pmset", "displaysleepnow"]),
            ]
        else:  # Linux best-effort fallback
            commands = [
                ("Killing browsers", ["pkill", "-f", "chrome|firefox"]),
                ("Locking screen", ["loginctl", "lock-session"]),
            ]

        for description, cmd in commands:
            try:
                print(f"  -> {description}")
                self.logger.warning("LOCKDOWN action: %s", description)
                subprocess.run(cmd, check=False,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            except FileNotFoundError:
                print(f"     [skip] command not available: {cmd[0]}")
                self.logger.error("LOCKDOWN command not available: %s", cmd[0])
            except Exception as err:  # pragma: no cover - defensive
                print(f"     [error] {description} failed: {err}")
                self.logger.error("LOCKDOWN step '%s' failed: %s", description, err)

    def execute_code_red(self):
        """Capture forensics, then close apps/browsers and lock (NO prompt).

        This is the version the web API calls (the frontend already confirms).
        """
        self.logger.warning("CODE_RED initiated.")
        self.speak("Initiating Code Red. Capturing forensics, then locking down the host.")
        self._capture_forensic_snapshot()
        print("  Engaging lockdown protocols...")
        self._run_lockdown_commands()
        self.logger.warning("CODE_RED containment dispatched.")

    def execute_incident_response(self):
        """CLI wrapper: confirm, then run the Code Red containment sequence."""
        self._section("INCIDENT RESPONSE - HOST ISOLATION")
        print("  WARNING: this will capture forensics, then CLOSE all open")
        print("           applications and browsers and LOCK the screen.")
        print("           Windows Explorer and this tool are preserved.")
        confirm = input("\n  Proceed with host isolation? [Y/N]: ").strip().lower()

        if confirm not in ("y", "yes"):
            print("  Aborted. No containment actions taken.")
            self.logger.info("INCIDENT_RESPONSE aborted by operator.")
            return

        self.execute_code_red()


# ===========================================================================
#  CLI MENU
# ===========================================================================

BANNER = r"""
   ___  ___  ___ _   _ _____ ___
  |_  |/ _ \| _ \ | | |_   _/ __|
   |_/ / (_) |   / |_| | | | \__ \
  |___/\___/|_|_\\___/  |_| |___/

  J.A.R.V.I.S.
  Joint Automated Response & Vulnerability Inspection System
"""

MENU = """
  [1] Scan Local Network Sockets (IDS)
  [2] Perform File Hash Audit
  [3] Query IP Threat Intelligence
  [4] Analyze Suspicious Email (.eml)
  [9] EXECUTE INCIDENT RESPONSE (Isolate Host)
  [0] Exit
"""


def main():
    jarvis = CyberJarvis()
    print(BANNER)
    print(f"  SIEM logging to: {SIEM_LOG_FILE}")
    if not API_KEY:
        print("  [i] AbuseIPDB key not set (.env) - option 3 will run offline.")

    while True:
        print(MENU)
        try:
            choice = input("  jarvis> ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\n  Session terminated.")
            jarvis.logger.info("JARVIS CLI session ended (interrupt).")
            break

        if choice == "1":
            jarvis.monitor_network()
        elif choice == "2":
            path = input("  Enter file path to audit: ")
            jarvis.file_hash_audit(path)
        elif choice == "3":
            ip = input("  Enter target IP address: ")
            jarvis.query_ip(ip)
        elif choice == "4":
            path = input("  Enter path to .eml file: ")
            jarvis.report_email(path)
        elif choice == "9":
            jarvis.execute_incident_response()
        elif choice == "0":
            print("\n  Shutting down. Stay vigilant.")
            jarvis.logger.info("JARVIS CLI session ended (operator exit).")
            break
        else:
            print("  [!] Invalid selection. Choose 1, 2, 3, 4, 9, or 0.")


if __name__ == "__main__":
    main()
