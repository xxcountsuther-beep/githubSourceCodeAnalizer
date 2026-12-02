"use client";

import { use, useEffect, useState } from "react";
import { useRouter } from "next/navigation";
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
  const router = useRouter();
  const [status, setStatus] = useState<Status>({ phase: "ingestion", progress: 5, done: false });
  const [report, setReport] = useState<Report | null>(null);
  const [pollError, setPollError] = useState("");

  useEffect(() => {
    let timer: ReturnType<typeof setInterval>;
    let active = true;
    async function poll() {
      try {
        const nextStatus = await getScanStatus(id);
        if (!active) return;
        setPollError("");
        setStatus(nextStatus);
        if (nextStatus.done) {
          clearInterval(timer);
          if (nextStatus.error) return;
          setReport(await getScanReport(id));
        }
      } catch (caught) {
        if (active) {
          setPollError(caught instanceof Error ? caught.message : "No se pudo actualizar el progreso");
        }
      }
    }
    timer = setInterval(poll, 3000);
    void poll();
    return () => {
      active = false;
      clearInterval(timer);
    };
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
      <nav aria-label="Navegación del análisis" className="mx-auto mb-6 flex max-w-3xl flex-wrap items-center justify-between gap-3">
        <button
          type="button"
          onClick={() => router.push("/")}
          className="rounded-lg border border-zinc-700 px-4 py-2 text-sm text-zinc-200 hover:border-emerald-500"
        >
          ← Inicio / APIs
        </button>
        <button
          type="button"
          disabled={!report}
          onClick={() => document.getElementById("scan-report")?.scrollIntoView({ behavior: "smooth" })}
          className="rounded-lg border border-zinc-700 px-4 py-2 text-sm text-zinc-200 hover:border-emerald-500 disabled:cursor-not-allowed disabled:opacity-40"
        >
          {report ? "Siguiente: informe ↓" : "Siguiente: informe (en espera)"}
        </button>
      </nav>
      {!report ? (
        <section className="mx-auto max-w-3xl rounded-xl border border-zinc-800 bg-zinc-900/60 p-6">
          <h1 className="mb-6 text-2xl font-bold">Analizando proyecto</h1>
          {status.error ? (
            <div className="space-y-4">
              <p className="text-red-400">Error: {status.error}</p>
              <button
                type="button"
                onClick={() => router.push("/")}
                className="rounded-lg border border-zinc-700 px-4 py-2 text-sm hover:border-emerald-500"
              >
                Volver a inicio y revisar las APIs
              </button>
            </div>
          ) : (
            <ProgressTracker phase={status.phase} progress={status.progress} />
          )}
          {pollError && <p role="status" className="mt-4 text-sm text-amber-300">{pollError} Reintentando automáticamente…</p>}
        </section>
      ) : (
        <div id="scan-report" className="space-y-6 scroll-mt-6">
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
