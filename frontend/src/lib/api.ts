export const API_URL =
  process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

export type RuntimeApiKeyPayload = {
  groq_api_key: string;
  vt_api_key: string;
  nvd_api_key: string;
};

export type ApiCheck = {
  valid: boolean;
  skipped?: boolean;
  message: string;
};

export type ApiConfigResult = {
  ready: boolean;
  configured: {
    groq: boolean;
    virustotal: boolean;
    nvd: boolean;
  };
  checks?: Record<string, ApiCheck>;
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
  return response.json() as Promise<ApiConfigResult>;
}

export async function startRepoScan(repoUrl: string, allowPublicUploads: boolean) {
  const response = await fetch(`${API_URL}/api/scan`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ repo_url: repoUrl, allow_public_uploads: allowPublicUploads }),
  });
  if (!response.ok) throw new Error(await response.text());
  return response.json() as Promise<{ job_id: string }>;
}

export async function startZipScan(file: File, allowPublicUploads: boolean) {
  const form = new FormData();
  form.append("file", file);
  form.append("allow_public_uploads", String(allowPublicUploads));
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

export async function getScanProgress(jobId: string) {
  const response = await fetch(`${API_URL}/api/scan/${jobId}/status`, { cache: "no-store" });
  if (!response.ok) throw new Error("No se pudo consultar el progreso");
  return response.json();
}
