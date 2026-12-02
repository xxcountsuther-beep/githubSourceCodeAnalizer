"use client";

const phases = [
  ["clamav", "ClamAV"],
  ["virustotal", "VirusTotal"],
  ["semgrep", "Semgrep"],
  ["openai", "OpenAI"],
  ["sandbox", "Sandbox"],
];

export default function ProgressTracker({ phase, progress }: { phase: string; progress: number }) {
  const normalized = phase === "clamav_vt" ? "clamav" : phase;
  const current = phases.findIndex(([key]) => key === normalized);
  return (
    <div>
      <div className="mb-3 h-2 overflow-hidden rounded-full bg-zinc-800">
        <div className="h-full bg-emerald-500 transition-all" style={{ width: `${progress}%` }} />
      </div>
      <div className="grid grid-cols-2 gap-2 text-xs sm:grid-cols-5">
        {phases.map(([key, label], index) => (
          <div
            key={key}
            className={`rounded-md border px-2 py-2 text-center ${
              index <= current ? "border-emerald-500 text-emerald-400" : "border-zinc-800 text-zinc-500"
            }`}
          >
            {label}
          </div>
        ))}
      </div>
    </div>
  );
}
