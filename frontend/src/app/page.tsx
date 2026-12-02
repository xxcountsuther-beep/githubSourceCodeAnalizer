"use client";

import { useRouter } from "next/navigation";
import { FormEvent, useEffect, useState } from "react";
import FileUpload from "@/components/FileUpload";
import RepoUrlInput from "@/components/RepoUrlInput";
import { ApiCheck, configureApiKeys, getApiConfigStatus, RuntimeApiKeyPayload, startRepoScan, startZipScan } from "@/lib/api";

const API_CHECK_LABELS: Record<string, string> = {
  groq: "Groq",
  virustotal: "VirusTotal",
  nvd: "NVD",
};

export default function Home() {
  const router = useRouter();
  const [repoUrl, setRepoUrl] = useState("");
  const [zipFile, setZipFile] = useState<File | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [configReady, setConfigReady] = useState<boolean | null>(null);
  const [editingKeys, setEditingKeys] = useState(false);
  const [savingKeys, setSavingKeys] = useState(false);
  const [apiChecks, setApiChecks] = useState<Record<string, ApiCheck>>({});
  const [allowPublicUploads, setAllowPublicUploads] = useState(false);
  const [keys, setKeys] = useState<RuntimeApiKeyPayload>({
    groq_api_key: "",
    vt_api_key: "",
    nvd_api_key: "",
  });

  useEffect(() => {
    getApiConfigStatus()
      .then((status) => setConfigReady(status.ready))
      .catch((caught) => {
        setError(caught instanceof Error ? caught.message : "Error al consultar configuración");
        setConfigReady(false);
      });
  }, []);

  async function saveKeys(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSavingKeys(true);
    setError("");
    try {
      const result = await configureApiKeys(keys);
      setApiChecks(result.checks || {});
      setConfigReady(result.ready);
      if (result.ready) {
        setKeys({ groq_api_key: "", vt_api_key: "", nvd_api_key: "" });
        setEditingKeys(false);
      } else {
        setError("No se guardaron las claves. Corrige los servicios que fallaron para continuar.");
      }
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Error al guardar las claves");
    } finally {
      setSavingKeys(false);
    }
  }

  async function analyze() {
    setLoading(true);
    setError("");
    try {
      const result = zipFile
        ? await startZipScan(zipFile, allowPublicUploads)
        : await startRepoScan(repoUrl, allowPublicUploads);
      router.push(`/results/${result.job_id}`);
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Error al iniciar el análisis");
    } finally {
      setLoading(false);
    }
  }

  return (
    <main className="mx-auto flex min-h-screen max-w-3xl flex-col justify-center px-4 py-12">
      <div className="mb-8">
        <p className="mb-2 text-sm font-semibold uppercase tracking-widest text-emerald-400">Security Scanner</p>
        <h1 className="text-4xl font-bold">Analiza código antes de ejecutarlo</h1>
        <p className="mt-3 text-zinc-400">
          Revisa malware, privilegios, memoria remota, registro de Windows y patrones asociados a CVEs.
        </p>
      </div>
      <nav aria-label="Pasos del análisis" className="mb-5 flex flex-wrap gap-3">
        <button
          type="button"
          onClick={() => document.getElementById("api-config")?.scrollIntoView({ behavior: "smooth" })}
          className="rounded-lg border border-zinc-700 px-4 py-2 text-sm text-zinc-200 hover:border-emerald-500"
        >
          1. Configurar APIs
        </button>
        <button
          type="button"
          disabled={configReady !== true || editingKeys}
          onClick={() => document.getElementById("scan-source")?.scrollIntoView({ behavior: "smooth" })}
          className="rounded-lg border border-zinc-700 px-4 py-2 text-sm text-zinc-200 hover:border-emerald-500 disabled:cursor-not-allowed disabled:opacity-40"
        >
          2. Seleccionar proyecto
        </button>
      </nav>
      <section className="space-y-6 rounded-xl border border-zinc-800 bg-zinc-900/60 p-5 sm:p-8">
        <div id="api-config" className="scroll-mt-6">
        {configReady === null ? (
          <p className="text-sm text-zinc-400">Comprobando configuración segura…</p>
        ) : !configReady || editingKeys ? (
          <form onSubmit={saveKeys} className="space-y-4 rounded-lg border border-amber-700/60 bg-amber-950/20 p-4">
            <div>
              <h2 className="font-semibold text-amber-300">Configura las API keys</h2>
              <p className="mt-1 text-sm text-zinc-400">
                Groq y VirusTotal son necesarias; NVD es opcional. Groq ofrece uso gratuito sujeto a límites.
                Al continuar se hacen peticiones de prueba, incluida una generación breve de Groq.
                El código fuente se enviará a Groq para el análisis. Las claves solo se guardan en memoria si las comprobaciones
                pasan y se borran al apagar el servidor.
              </p>
            </div>
            {([
              ["groq_api_key", "Groq API key (gratuita)", true],
              ["vt_api_key", "VirusTotal API key", true],
              ["nvd_api_key", "NVD API key (opcional)", false],
            ] as const).map(([field, label, required]) => (
              <label key={field} className="block text-sm text-zinc-300">
                <span className="mb-1 block">{label}</span>
                <input
                  type="password"
                  name={field}
                  autoComplete="new-password"
                  required={required}
                  value={keys[field]}
                  onChange={(event) => setKeys((current) => ({ ...current, [field]: event.target.value }))}
                  className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 text-zinc-100 outline-none focus:border-emerald-500"
                />
              </label>
            ))}
            <button
              type="submit"
              disabled={savingKeys}
              className="w-full rounded-lg border border-amber-600 px-4 py-2 font-semibold text-amber-300 disabled:opacity-50"
            >
              {savingKeys ? "Verificando APIs..." : editingKeys ? "Verificar y actualizar claves" : "Verificar y guardar claves"}
            </button>
            {Object.keys(apiChecks).length > 0 && (
              <ul aria-live="polite" className="space-y-2 rounded-lg border border-zinc-800 bg-zinc-950/60 p-3 text-sm">
                {Object.entries(apiChecks).map(([name, check]) => (
                  <li key={name} className={check.valid ? "text-emerald-300" : "text-red-300"}>
                    <span className="font-semibold">
                      {check.valid ? "✓" : "✕"} {API_CHECK_LABELS[name] || name}:
                    </span>{" "}
                    {check.message}
                  </li>
                ))}
              </ul>
            )}
            {editingKeys && (
              <button
                type="button"
                onClick={() => {
                  setEditingKeys(false);
                  setError("");
                  setKeys({ groq_api_key: "", vt_api_key: "", nvd_api_key: "" });
                }}
                className="w-full rounded-lg border border-zinc-700 px-4 py-2 text-sm text-zinc-300 hover:border-zinc-500"
              >
                Cancelar edición
              </button>
            )}
          </form>
        ) : (
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-emerald-800 bg-emerald-950/20 p-3">
            <p className="text-sm text-emerald-300">
              APIs configuradas en memoria. Al reiniciar el servidor tendrás que introducirlas de nuevo.
            </p>
            <button
              type="button"
              onClick={() => setEditingKeys(true)}
              className="rounded-lg border border-emerald-700 px-3 py-2 text-sm text-emerald-300 hover:bg-emerald-950"
            >
              Cambiar API keys
            </button>
          </div>
        )}
        </div>
        {configReady === true && !editingKeys ? (
        <div id="scan-source" className="scroll-mt-6 space-y-6">
        <div>
          <label className="mb-2 block text-sm text-zinc-300">Repositorio de GitHub</label>
          <RepoUrlInput value={repoUrl} onChange={(value) => { setRepoUrl(value); setZipFile(null); }} />
        </div>
        <div className="flex items-center gap-3 text-xs text-zinc-500"><span className="h-px flex-1 bg-zinc-800" /> O <span className="h-px flex-1 bg-zinc-800" /></div>
        <div>
          <label className="mb-2 block text-sm text-zinc-300">Archivo ZIP</label>
          <FileUpload onFile={(file) => { setZipFile(file); setRepoUrl(""); }} />
        </div>
        <label className="flex items-start gap-3 rounded-lg border border-amber-900/70 bg-amber-950/20 p-3 text-sm text-amber-200">
          <input
            type="checkbox"
            checked={allowPublicUploads}
            onChange={(event) => setAllowPublicUploads(event.target.checked)}
            className="mt-1 accent-amber-500"
          />
          <span>
            Permitir enviar un archivo sospechoso a VirusTotal para análisis de comportamiento. Es opcional;
            el archivo podrá ser compartido públicamente por VirusTotal. Si no marcas esta casilla, solo se
            consultarán informes existentes y no se subirá ningún archivo.
          </span>
        </label>
        {error && <p className="text-sm text-red-400">{error}</p>}
        <button
          disabled={configReady !== true || loading || (!repoUrl && !zipFile)}
          onClick={analyze}
          className="w-full rounded-lg bg-emerald-500 px-4 py-3 font-semibold text-zinc-950 disabled:cursor-not-allowed disabled:opacity-50"
        >
          {loading ? "Iniciando..." : "Analizar"}
        </button>
        </div>
        ) : (
          <div id="scan-source" className="scroll-mt-6 rounded-lg border border-zinc-800 bg-zinc-950/40 p-4 text-sm text-zinc-400">
            {error && <p className="mb-3 text-red-400">{error}</p>}
            Verifica primero las API keys. La selección de repositorio o ZIP se desbloqueará cuando las comprobaciones necesarias terminen correctamente.
          </div>
        )}
      </section>
      <footer className="mt-10 border-t border-zinc-800 pt-6">
        <h2 className="mb-3 text-sm font-semibold text-zinc-300">Obtener API keys</h2>
        <ul className="flex flex-col gap-2 text-sm sm:flex-row sm:flex-wrap sm:gap-x-6">
          <li>
            <a className="text-emerald-400 hover:underline" href="https://www.virustotal.com/gui/my-apikeys" target="_blank" rel="noopener noreferrer">
              VirusTotal API key
            </a>
          </li>
          <li>
            <a className="text-emerald-400 hover:underline" href="https://console.groq.com/keys" target="_blank" rel="noopener noreferrer">
              Groq API key (nivel gratuito)
            </a>
          </li>
          <li>
            <a className="text-emerald-400 hover:underline" href="https://nvd.nist.gov/developers/request-an-api-key" target="_blank" rel="noopener noreferrer">
              NVD API key
            </a>
          </li>
        </ul>
      </footer>
    </main>
  );
}
