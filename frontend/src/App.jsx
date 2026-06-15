import { useCallback, useEffect, useState } from "react";
import JarvisCore from "./components/JarvisCore.jsx";
import ControlPanel from "./components/ControlPanel.jsx";
import Terminal from "./components/Terminal.jsx";
import {
  analyzeEmailRaw,
  analyzeEmailUpload,
  analyzeFile,
  analyzeIp,
  getLogs,
  getStatus,
  setVoice,
  triggerCodeRed,
} from "./api.js";

export default function App() {
  const [logs, setLogs] = useState([]);
  const [status, setStatus] = useState(null);
  const [voiceEnabled, setVoiceEnabled] = useState(false);
  const [busy, setBusy] = useState(false);

  // Append a local UI line on top of whatever the backend already logged.
  const pushLocal = useCallback((text) => {
    const stamp = new Date().toLocaleTimeString();
    setLogs((prev) => [...prev, `${stamp} [UI] ${text}`].slice(-300));
  }, []);

  // Poll status + logs every 2s so the HUD and terminal stay live.
  useEffect(() => {
    let active = true;
    const poll = async () => {
      try {
        const [s, l] = await Promise.all([getStatus(), getLogs(120)]);
        if (!active) return;
        setStatus(s.data);
        setVoiceEnabled(s.data.voice_enabled);
        setLogs(l.data.logs || []);
      } catch {
        // Backend not reachable yet; keep trying silently.
      }
    };
    poll();
    const id = setInterval(poll, 2000);
    return () => {
      active = false;
      clearInterval(id);
    };
  }, []);

  const handleToggleVoice = async (next) => {
    setBusy(true);
    try {
      const res = await setVoice(next);
      setVoiceEnabled(res.data.voice_enabled);
      pushLocal(res.data.message);
    } catch {
      pushLocal("Failed to toggle voice mode (backend offline?).");
    } finally {
      setBusy(false);
    }
  };

  const handleAnalyzeIp = async (ip) => {
    if (!ip) return pushLocal("Enter an IP address first.");
    setBusy(true);
    pushLocal(`Requesting threat intel for ${ip}…`);
    try {
      const res = await analyzeIp(ip);
      pushLocal(res.data.message);
    } catch {
      pushLocal("IP analysis request failed.");
    } finally {
      setBusy(false);
    }
  };

  const handleAnalyzeFile = async (path) => {
    if (!path) return pushLocal("Enter a file path first.");
    setBusy(true);
    pushLocal(`Hashing file ${path}…`);
    try {
      const res = await analyzeFile(path);
      pushLocal(res.data.message);
    } catch {
      pushLocal("File analysis request failed.");
    } finally {
      setBusy(false);
    }
  };

  const handleAnalyzeEmailUpload = async (file) => {
    if (!file) return pushLocal("Choose a .eml file first.");
    setBusy(true);
    pushLocal(`Uploading ${file.name} for analysis…`);
    try {
      const res = await analyzeEmailUpload(file);
      pushLocal(res.data.message);
    } catch {
      pushLocal("Email upload analysis failed (backend offline?).");
    } finally {
      setBusy(false);
    }
  };

  const handleAnalyzeEmailRaw = async (raw) => {
    if (!raw?.trim()) return pushLocal("Paste the raw email source first.");
    setBusy(true);
    pushLocal("Analyzing pasted email source…");
    try {
      const res = await analyzeEmailRaw(raw);
      pushLocal(res.data.message);
    } catch {
      pushLocal("Pasted email analysis failed (backend offline?).");
    } finally {
      setBusy(false);
    }
  };

  const handleCodeRed = async () => {
    if (!window.confirm("CODE RED will lock the screen, kill browsers and cut the network. Proceed?"))
      return;
    setBusy(true);
    pushLocal("⚠ CODE RED dispatched.");
    try {
      const res = await triggerCodeRed();
      pushLocal(res.data.message);
    } catch {
      pushLocal("Code Red request failed.");
    } finally {
      setBusy(false);
    }
  };

  const handleDiagnostics = async () => {
    setBusy(true);
    try {
      const res = await getStatus();
      const s = res.data;
      pushLocal(
        `Diagnostics: ${s.threat_level} | ${s.established_count} connections | ` +
          `${s.flagged_count} flagged | CPU ${s.cpu_percent ?? "?"}% | MEM ${s.memory_percent ?? "?"}%`
      );
    } catch {
      pushLocal("Diagnostics request failed.");
    } finally {
      setBusy(false);
    }
  };

  const alert = status?.threat_level === "CRITICAL";

  return (
    <div className="flex h-screen flex-col">
      {/* Top bar */}
      <header className="flex items-center justify-between border-b border-cyber-border px-6 py-3">
        <h1 className="text-lg font-bold tracking-[0.4em] text-cyan-300">
          J.A.R.V.I.S
        </h1>
        <div className="flex items-center gap-4 text-xs">
          <span className={alert ? "text-red-400" : "text-cyan-400"}>
            THREAT: {status?.threat_level ?? "—"}
          </span>
          <span className={voiceEnabled ? "text-cyan-300" : "text-slate-500"}>
            MIC: {voiceEnabled ? "LIVE" : "OFF"}
          </span>
          <span className={status?.online ? "text-emerald-400" : "text-red-400"}>
            ● {status?.online ? "ONLINE" : "OFFLINE"}
          </span>
        </div>
      </header>

      {/* Three-column dashboard */}
      <main className="grid flex-1 grid-cols-[320px_minmax(0,1fr)_400px] overflow-hidden">
        <section className="min-w-0 overflow-hidden border-r border-cyber-border">
          <ControlPanel
            voiceEnabled={voiceEnabled}
            onToggleVoice={handleToggleVoice}
            onAnalyzeIp={handleAnalyzeIp}
            onAnalyzeFile={handleAnalyzeFile}
            onAnalyzeEmailUpload={handleAnalyzeEmailUpload}
            onAnalyzeEmailRaw={handleAnalyzeEmailRaw}
            onCodeRed={handleCodeRed}
            onDiagnostics={handleDiagnostics}
            busy={busy}
          />
        </section>

        <section className="relative min-w-0 overflow-hidden">
          <JarvisCore alert={alert} />
          <div className="pointer-events-none absolute bottom-6 left-1/2 -translate-x-1/2 text-center">
            <p className="text-xs uppercase tracking-[0.3em] text-cyan-500/70">
              Core Status
            </p>
            <p className={`text-sm ${alert ? "text-red-400" : "text-cyan-300"}`}>
              {alert ? "INTRUSION DETECTED" : "ALL SYSTEMS NOMINAL"}
            </p>
          </div>
        </section>

        <section className="min-w-0 overflow-hidden border-l border-cyber-border">
          <Terminal logs={logs} />
        </section>
      </main>
    </div>
  );
}
