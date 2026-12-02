"use client";

import { useRouter } from "next/navigation";
import { FormEvent, useEffect, useState } from "react";
import FileUpload from "@/components/FileUpload";
import RepoUrlInput from "@/components/RepoUrlInput";
import { configureApiKeys, getApiConfigStatus, RuntimeApiKeyPayload, startRepoScan, startZipScan } from "@/lib/api";

export default function Home() {
  const router = useRouter();
  const [repoUrl, setRepoUrl] = useState("");
  const [zipFile, setZipFile] = useState<File | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [configReady, setConfigReady] = useState<boolean | null>(null);
  const [savingKeys, setSavingKeys] = useState(false);
  const [keys, setKeys] = useState<RuntimeApiKeyPayload>({
    openai_api_key: "",
    vt_api_key: "",
    hybrid_api_key: "",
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
      await configureApiKeys(keys);
      setKeys({ openai_api_key: "", vt_api_key: "", hybrid_api_key: "", nvd_api_key: "" });
      setConfigReady(true);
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
        ? await startZipScan(zipFile)
        : await startRepoScan(repoUrl);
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
      <section className="space-y-6 rounded-xl border border-zinc-800 bg-zinc-900/60 p-5 sm:p-8">
        {configReady === null ? (
          <p className="text-sm text-zinc-400">Comprobando configuración segura…</p>
        ) : !configReady ? (
          <form onSubmit={saveKeys} className="space-y-4 rounded-lg border border-amber-700/60 bg-amber-950/20 p-4">
            <div>
              <h2 className="font-semibold text-amber-300">Configura las API keys</h2>
              <p className="mt-1 text-sm text-zinc-400">
                OpenAI y VirusTotal son obligatorias. Hybrid Analysis y NVD son opcionales.
                Las claves solo se mantienen en la memoria del servidor y se borran al apagarlo.
              </p>
            </div>
            {([
              ["openai_api_key", "OpenAI API key", true],
              ["vt_api_key", "VirusTotal API key", true],
              ["hybrid_api_key", "Hybrid Analysis API key (opcional)", false],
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
              {savingKeys ? "Configurando..." : "Guardar solo en memoria"}
            </button>
          </form>
        ) : (
          <p className="rounded-lg border border-emerald-800 bg-emerald-950/20 p-3 text-sm text-emerald-300">
            APIs configuradas en memoria. Al reiniciar el servidor tendrás que introducirlas de nuevo.
          </p>
        )}
        <div>
          <label className="mb-2 block text-sm text-zinc-300">Repositorio de GitHub</label>
          <RepoUrlInput value={repoUrl} onChange={(value) => { setRepoUrl(value); setZipFile(null); }} />
        </div>
        <div className="flex items-center gap-3 text-xs text-zinc-500"><span className="h-px flex-1 bg-zinc-800" /> O <span className="h-px flex-1 bg-zinc-800" /></div>
        <div>
          <label className="mb-2 block text-sm text-zinc-300">Archivo ZIP</label>
          <FileUpload onFile={(file) => { setZipFile(file); setRepoUrl(""); }} />
        </div>
        {error && <p className="text-sm text-red-400">{error}</p>}
        <button
          disabled={configReady !== true || loading || (!repoUrl && !zipFile)}
          onClick={analyze}
          className="w-full rounded-lg bg-emerald-500 px-4 py-3 font-semibold text-zinc-950 disabled:cursor-not-allowed disabled:opacity-50"
        >
          {loading ? "Iniciando..." : "Analizar"}
        </button>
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
            <a className="text-emerald-400 hover:underline" href="https://platform.openai.com/api-keys" target="_blank" rel="noopener noreferrer">
              OpenAI API key (portal oficial)
            </a>
          </li>
          <li>
            <a className="text-emerald-400 hover:underline" href="https://hybrid-analysis.com/signup" target="_blank" rel="noopener noreferrer">
              Hybrid Analysis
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
