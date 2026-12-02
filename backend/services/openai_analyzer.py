import json
from pathlib import Path
from typing import Any

import httpx

from config import OPENAI_MODEL
from runtime_secrets import get_secret
from services.cve_updater import get_relevant_cve_context
from services.windows_docs_updater import get_windows_docs_summary


SYSTEM_PROMPT = """Eres un analista de seguridad ofensiva y defensiva especializado en Windows 11 Pro.
Audita el proyecto para detectar malware, escalado de privilegios, acceso no autorizado a memoria,
modificación sospechosa del registro, comunicación C2, exfiltración, CVEs conocidos y evasión.

Base de datos de CVEs actualizada:
{CVE_DATA}

Documentación relevante de Windows 11 Pro:
{WINDOWS_DOCS_SUMMARY}

Devuelve SIEMPRE JSON válido en español con este esquema:
{{
  "veredicto": "LIMPIO" | "WARNING" | "CRITICAL",
  "resumen": "Párrafo de 3-5 líneas en español",
  "flujo_ejecucion": "Descripción breve",
  "hallazgos": [
    {{
      "archivo": "ruta",
      "linea": 123,
      "tipo": "privilege_escalation" | "memory_access" | "registry" | "network" | "keylogger" | "persistence" | "evasion" | "cve_match" | "other",
      "severidad": "info" | "warning" | "critical",
      "descripcion": "Qué hace exactamente",
      "api_windows": "Nombre de la API o comando",
      "cve_asociado": "CVE-XXXX-XXXXX" | null,
      "mitre_attack": "TXXXX.XX" | null,
      "recomendacion": "Qué debe cambiar el proyecto"
    }}
  ],
  "flujo_mermaid": "graph TD\\n  A[Inicio]"
}}"""


def read_source_chunks(work_dir: Path, max_total: int = 500_000) -> str:
    chunks: list[str] = []
    used = 0
    source_suffixes = {
        ".py", ".js", ".ts", ".tsx", ".jsx", ".c", ".cpp", ".h", ".hpp",
        ".cs", ".vb", ".ps1", ".bat", ".cmd", ".sh", ".vbs", ".asm",
    }
    for path in sorted(work_dir.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in source_suffixes:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        block = f"\n--- {path.relative_to(work_dir).as_posix()} ---\n{text}"
        remaining = max_total - used
        if remaining <= 0:
            break
        chunks.append(block[:remaining])
        used += min(len(block), remaining)
    return "".join(chunks)


async def analyze_repository(
    work_dir: Path,
    previous_findings: list[dict[str, Any]],
) -> dict[str, Any]:
    openai_api_key = get_secret("openai_api_key")
    if not openai_api_key:
        return {
            "configuration_error": "OpenAI API key not configured",
            "veredicto": "WARNING",
            "resumen": "OpenAI no está configurado. El análisis se basó únicamente en las herramientas locales disponibles.",
            "flujo_ejecucion": "",
            "hallazgos": [],
            "flujo_mermaid": "graph TD\n  A[Analisis local]",
        }

    source = read_source_chunks(work_dir)
    system = SYSTEM_PROMPT.format(
        CVE_DATA=get_relevant_cve_context(days=7),
        WINDOWS_DOCS_SUMMARY=get_windows_docs_summary(),
    )
    user = json.dumps({
        "source_code": source,
        "previous_findings": previous_findings,
    }, ensure_ascii=False)
    url = "https://api.openai.com/v1/chat/completions"
    payload = {
        "model": OPENAI_MODEL,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
        "temperature": 0.1,
        "response_format": {"type": "json_object"},
    }

    async with httpx.AsyncClient(timeout=60.0) as client:
        for attempt in range(2):
            try:
                response = await client.post(
                    url,
                    headers={"Authorization": f"Bearer {openai_api_key}"},
                    json=payload,
                )
                response.raise_for_status()
                data = response.json()
                text = data["choices"][0]["message"]["content"]
                return json.loads(text)
            except Exception:
                if attempt == 1:
                    raise
