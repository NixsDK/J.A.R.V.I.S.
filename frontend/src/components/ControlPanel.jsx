import { useState } from "react";

/** Reusable neon toggle switch. */
function Toggle({ checked, onChange, label }) {
  return (
    <div className="flex items-center justify-between">
      <span className="text-sm text-cyan-200">{label}</span>
      <button
        type="button"
        onClick={() => onChange(!checked)}
        className={`relative h-7 w-14 rounded-full border transition-colors ${
          checked
            ? "border-cyan-400 bg-cyan-500/30 shadow-glow"
            : "border-slate-600 bg-slate-800"
        }`}
      >
        <span
          className={`absolute top-0.5 h-6 w-6 rounded-full transition-transform ${
            checked
              ? "translate-x-7 bg-cyan-300"
              : "translate-x-0.5 bg-slate-400"
          }`}
        />
      </button>
    </div>
  );
}

/**
 * Left-hand controls: voice toggle, IP/file analysis inputs, and the two
 * primary action buttons (Code Red + Run Diagnostics).
 */
export default function ControlPanel({
  voiceEnabled,
  onToggleVoice,
  onAnalyzeIp,
  onAnalyzeFile,
  onAnalyzeEmailUpload,
  onAnalyzeEmailRaw,
  onCodeRed,
  onDiagnostics,
  busy,
}) {
  const [ip, setIp] = useState("");
  const [filePath, setFilePath] = useState("");
  const [emailFile, setEmailFile] = useState(null);
  const [emailRaw, setEmailRaw] = useState("");

  return (
    <div className="flex h-full flex-col gap-5 overflow-y-auto p-5">
      <h2 className="text-xs uppercase tracking-[0.3em] text-cyan-400">
        Controls
      </h2>

      {/* Voice mode toggle */}
      <div className="rounded-lg border border-cyber-border bg-cyber-panel/60 p-4 shadow-glow">
        <Toggle
          checked={voiceEnabled}
          onChange={onToggleVoice}
          label="Voice Mode (Vosk)"
        />
        <p className="mt-2 text-xs text-slate-500">
          Toggles the offline microphone listener on the backend.
        </p>
      </div>

      {/* IP analysis */}
      <div className="rounded-lg border border-cyber-border bg-cyber-panel/60 p-4">
        <label className="text-sm text-cyan-200">Analyze IP / CIDR</label>
        <input
          value={ip}
          onChange={(e) => setIp(e.target.value)}
          placeholder="e.g. 8.8.8.8"
          className="mt-2 w-full rounded border border-cyber-border bg-slate-900/80 px-3 py-2 text-sm text-cyan-100 outline-none focus:border-cyan-400"
        />
        <button
          onClick={() => onAnalyzeIp(ip)}
          disabled={busy}
          className="mt-3 w-full rounded border border-cyan-500/50 bg-cyan-500/10 py-2 text-sm font-semibold text-cyan-200 transition hover:bg-cyan-500/25 disabled:opacity-40"
        >
          Run Threat Intel
        </button>
      </div>

      {/* File analysis */}
      <div className="rounded-lg border border-cyber-border bg-cyber-panel/60 p-4">
        <label className="text-sm text-cyan-200">Audit File (SHA-256)</label>
        <input
          value={filePath}
          onChange={(e) => setFilePath(e.target.value)}
          placeholder="C:\\path\\to\\file.exe"
          className="mt-2 w-full rounded border border-cyber-border bg-slate-900/80 px-3 py-2 text-sm text-cyan-100 outline-none focus:border-cyan-400"
        />
        <button
          onClick={() => onAnalyzeFile(filePath)}
          disabled={busy}
          className="mt-3 w-full rounded border border-cyan-500/50 bg-cyan-500/10 py-2 text-sm font-semibold text-cyan-200 transition hover:bg-cyan-500/25 disabled:opacity-40"
        >
          Compute Hash
        </button>
      </div>

      {/* Email analysis: upload a .eml file or paste raw source */}
      <div className="rounded-lg border border-cyber-border bg-cyber-panel/60 p-4">
        <label className="text-sm text-cyan-200">Analyze Email (.eml)</label>

        <input
          type="file"
          accept=".eml,message/rfc822,.txt"
          onChange={(e) => setEmailFile(e.target.files?.[0] ?? null)}
          className="mt-2 w-full text-xs text-slate-300 file:mr-3 file:rounded file:border file:border-cyan-500/50 file:bg-cyan-500/10 file:px-3 file:py-1.5 file:text-cyan-200 hover:file:bg-cyan-500/25"
        />
        <button
          onClick={() => onAnalyzeEmailUpload(emailFile)}
          disabled={busy || !emailFile}
          className="mt-3 w-full rounded border border-cyan-500/50 bg-cyan-500/10 py-2 text-sm font-semibold text-cyan-200 transition hover:bg-cyan-500/25 disabled:opacity-40"
        >
          Analyze Uploaded File
        </button>

        <div className="my-3 text-center text-[10px] uppercase tracking-widest text-slate-600">
          — or paste raw source —
        </div>

        <textarea
          value={emailRaw}
          onChange={(e) => setEmailRaw(e.target.value)}
          placeholder="Paste full email source (Gmail: Show original)…"
          rows={4}
          className="w-full resize-y rounded border border-cyber-border bg-slate-900/80 px-3 py-2 text-xs text-cyan-100 outline-none focus:border-cyan-400"
        />
        <button
          onClick={() => onAnalyzeEmailRaw(emailRaw)}
          disabled={busy || !emailRaw.trim()}
          className="mt-2 w-full rounded border border-cyan-500/50 bg-cyan-500/10 py-2 text-sm font-semibold text-cyan-200 transition hover:bg-cyan-500/25 disabled:opacity-40"
        >
          Analyze Pasted Source
        </button>
      </div>

      {/* Primary actions */}
      <div className="mt-auto space-y-3">
        <button
          onClick={onDiagnostics}
          disabled={busy}
          className="w-full rounded border border-cyan-400/60 bg-cyan-500/10 py-3 text-sm font-bold uppercase tracking-widest text-cyan-200 transition hover:bg-cyan-500/25 disabled:opacity-40"
        >
          Run Diagnostics
        </button>
        <button
          onClick={onCodeRed}
          disabled={busy}
          className="w-full rounded border border-red-500 bg-red-600/20 py-3 text-sm font-bold uppercase tracking-widest text-red-300 shadow-glow-danger transition hover:bg-red-600/40 disabled:opacity-40"
        >
          ⚠ Code Red
        </button>
      </div>
    </div>
  );
}
