import { useEffect, useRef } from "react";

/** Colourise a log line based on its severity keyword. */
function lineColor(line) {
  if (/\[ERROR\]|\[CRITICAL\]/.test(line)) return "text-red-400";
  if (/\[WARNING\]|CANARY_ALERT|CODE_RED/.test(line)) return "text-amber-300";
  if (/JARVIS:/.test(line)) return "text-cyan-300";
  return "text-slate-400";
}

/**
 * Right-hand scrolling terminal that streams backend log lines. Auto-scrolls
 * to the newest entry whenever the log list grows.
 */
export default function Terminal({ logs }) {
  const endRef = useRef(null);

  useEffect(() => {
    endRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [logs]);

  return (
    <div className="flex h-full min-w-0 flex-col p-5">
      <h2 className="mb-3 text-xs uppercase tracking-[0.3em] text-cyan-400">
        SIEM Terminal
      </h2>
      <div className="min-w-0 flex-1 overflow-y-auto overflow-x-hidden rounded-lg border border-cyber-border bg-black/60 p-3 text-xs leading-relaxed">
        {logs.length === 0 ? (
          <p className="text-slate-600">Awaiting backend telemetry…</p>
        ) : (
          logs.map((line, i) => (
            <div
              key={i}
              className={`whitespace-pre-wrap break-words ${lineColor(line)}`}
            >
              {line}
            </div>
          ))
        )}
        <div ref={endRef} />
      </div>
    </div>
  );
}
