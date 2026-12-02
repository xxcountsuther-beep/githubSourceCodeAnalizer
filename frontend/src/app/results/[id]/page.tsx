"use client";

import { use, useEffect, useState } from "react";
import MermaidDiagram from "@/components/MermaidDiagram";
import ProgressTracker from "@/components/ProgressTracker";
import ReportTable from "@/components/ReportTable";
import VerdictBadge from "@/components/VerdictBadge";
import { getScanReport, getScanStatus } from "@/lib/api";

type Status = { phase: string; progress: number; done: boolean; error?: string };
type Report = {
  veredicto: string;
  resumen: string;
  flujo_mermaid: string;
  hallazgos: any[];
  warnings: string[];
  phase_errors: { phase: string; message: string }[];
  sandbox: Record<string, unknown>;
};

export default function ResultsPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = use(params);
  const [status, setStatus] = useState<Status>({ phase: "ingestion", progress: 5, done: false });
  const [report, setReport] = useState<Report | null>(null);

  useEffect(() => {
    let timer: ReturnType<typeof setInterval>;
    async function poll() {
      try {
        const nextStatus = await getScanStatus(id);
        setStatus(nextStatus);
        if (nextStatus.done) {
          clearInterval(timer);
          if (nextStatus.error) return;
          setReport(await getScanReport(id));
        }
      } catch {
        // Keep polling while the backend is starting.
      }
    }
    poll();
    timer = setInterval(poll, 3000);
    return () => clearInterval(timer);
  }, [id]);

  function downloadJson() {
    if (!report) return;
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `security-report-${id}.json`;
    link.click();
    URL.revokeObjectURL(url);
  }

  return (
    <main className="mx-auto min-h-screen max-w-7xl px-4 py-8">
      {!report ? (
        <section className="mx-auto max-w-3xl rounded-xl border border-zinc-800 bg-zinc-900/60 p-6">
          <h1 className="mb-6 text-2xl font-bold">Analizando proyecto</h1>
          {status.error ? (
            <p className="text-red-400">Error: {status.error}</p>
          ) : (
            <ProgressTracker phase={status.phase} progress={status.progress} />
          )}
        </section>
      ) : (
        <div className="space-y-6">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <VerdictBadge verdict={report.veredicto} />
            <button onClick={downloadJson} className="rounded-lg border border-zinc-700 px-4 py-2 hover:border-emerald-500">
              Descargar JSON
            </button>
          </div>
          <section className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-5">
            <h2 className="mb-3 text-xl font-semibold">Resumen</h2>
            <p className="leading-7 text-zinc-300">{report.resumen}</p>
          </section>
          {report.phase_errors?.length > 0 && (
            <section className="rounded-xl border border-amber-800 bg-amber-950/20 p-5">
              <h2 className="mb-2 font-semibold">Errores de fases</h2>
              {report.phase_errors.map((error, index) => (
                <p key={index} className="text-sm text-amber-300">{error.phase}: {error.message}</p>
              ))}
            </section>
          )}
          <section className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-5">
            <h2 className="mb-4 text-xl font-semibold">Hallazgos</h2>
            <ReportTable findings={report.hallazgos} />
          </section>
          <section className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-5">
            <h2 className="mb-4 text-xl font-semibold">Flujo de ejecución</h2>
            <MermaidDiagram chart={report.flujo_mermaid} />
          </section>
          {Boolean(report.sandbox?.warning) && (
            <section className="rounded-xl border border-zinc-800 p-5 text-sm text-zinc-400">
              <strong>Sandbox:</strong> {String(report.sandbox.warning)}
            </section>
          )}
        </div>
      )}
    </main>
  );
}
