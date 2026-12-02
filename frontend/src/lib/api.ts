export const API_URL =
  process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

export type RuntimeApiKeyPayload = {
  openai_api_key: string;
  vt_api_key: string;
  hybrid_api_key: string;
  nvd_api_key: string;
};

export async function getApiConfigStatus() {
  const response = await fetch(`${API_URL}/api/config/status`, { cache: "no-store" });
  if (!response.ok) throw new Error("No se pudo consultar la configuración");
  return response.json() as Promise<{ ready: boolean }>;
}

export async function configureApiKeys(keys: RuntimeApiKeyPayload) {
  const response = await fetch(`${API_URL}/api/config`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(keys),
  });
  if (!response.ok) {
    const body = await response.json().catch(() => null);
    throw new Error(body?.detail || "No se pudieron configurar las claves");
  }
  return response.json() as Promise<{ ready: boolean }>;
}

export async function startRepoScan(repoUrl: string) {
  const response = await fetch(`${API_URL}/api/scan`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ repo_url: repoUrl }),
  });
  if (!response.ok) throw new Error(await response.text());
  return response.json() as Promise<{ job_id: string }>;
}

export async function startZipScan(file: File) {
  const form = new FormData();
  form.append("file", file);
  const response = await fetch(`${API_URL}/api/scan`, {
    method: "POST",
    body: form,
  });
  if (!response.ok) throw new Error(await response.text());
  return response.json() as Promise<{ job_id: string }>;
}

export async function getScanStatus(jobId: string) {
  const response = await fetch(`${API_URL}/api/scan/${jobId}/status`);
  if (!response.ok) throw new Error("No se pudo consultar el progreso");
  return response.json();
}

export async function getScanReport(jobId: string) {
  const response = await fetch(`${API_URL}/api/scan/${jobId}/report`);
  if (!response.ok) throw new Error("No se pudo obtener el reporte");
  return response.json();
}
