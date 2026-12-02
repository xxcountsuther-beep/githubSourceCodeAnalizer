"use client";

const phases = [
  ["clamav", "ClamAV"],
  ["virustotal", "VirusTotal"],
  ["semgrep", "Semgrep"],
  ["groq", "Groq"],
  ["sandbox", "Sandbox VirusTotal"],
];

export default function ProgressTracker({ phase, progress }: { phase: string; progress: number }) {
  const phaseOrder: Record<string, number> = {
    ingestion: -1,
    clamav_vt: 0,
    semgrep: 2,
    groq: 3,
    sandbox: 4,
    complete: 5,
    error: 5,
  };
  const current = phaseOrder[phase] ?? -1;
  const clampedProgress = Math.min(100, Math.max(0, progress));
  const phaseLabel: Record<string, string> = {
    ingestion: "Preparando el proyecto",
    clamav_vt: "ClamAV y VirusTotal analizando en paralelo",
    semgrep: "Analizando patrones de código con Semgrep",
    groq: "Analizando contexto con Groq",
    sandbox: "Consultando análisis de comportamiento en VirusTotal",
    complete: "Análisis completado",
    error: "El análisis encontró un error",
  };
  return (
    <div aria-live="polite">
      <div className="mb-2 flex items-center justify-between gap-4 text-sm">
        <span className="text-zinc-300">{phaseLabel[phase] || "Procesando análisis"}</span>
        <span className="shrink-0 tabular-nums text-zinc-400">{clampedProgress}%</span>
      </div>
      <div className="mb-3 h-2 overflow-hidden rounded-full bg-zinc-800">
        <div
          className="h-full rounded-full bg-emerald-500 transition-[width] duration-700 ease-out"
          style={{ width: `${clampedProgress}%` }}
        />
      </div>
      <div className="grid grid-cols-2 gap-2 text-xs sm:grid-cols-5">
        {phases.map(([key, label], index) => (
          (() => {
            const isParallelScan = phase === "clamav_vt" && index < 2;
            const isComplete = phase === "complete" || index < current || isParallelScan && clampedProgress >= 35;
            const isActive = !isComplete && (isParallelScan || index === current);
            return (
          <div
            key={key}
            className={`rounded-md border px-2 py-2 text-center transition-colors ${
              isComplete
                ? "border-emerald-500/70 bg-emerald-500/10 text-emerald-400"
                : isActive
                  ? "animate-pulse border-emerald-500 text-emerald-300"
                  : "border-zinc-800 text-zinc-500"
            }`}
          >
            {isComplete ? `✓ ${label}` : label}
          </div>
            );
          })()
        ))}
      </div>
    </div>
  );
}
