import json
from pathlib import Path
from typing import Any

import httpx

from config import GROQ_MODEL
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

GROQ_CHAT_URL = "https://api.groq.com/openai/v1/chat/completions"


class GroqConfigurationError(Exception):
    pass


def describe_groq_error(
    status_code: int,
    error_code: str | None = None,
    error_message: str | None = None,
) -> str:
    detail = f" Detalle de Groq: {error_message[:400]}" if error_message else ""
    if status_code == 401:
        return (
            "Groq rechazó la API key (401). Comprueba que sea válida y esté activa en console.groq.com."
            f"{detail}"
        )
    if status_code == 403:
        return (
            f"La clave de Groq no tiene permiso para usar el modelo {GROQ_MODEL} (403). "
            f"Comprueba el acceso al modelo en Groq Cloud.{detail}"
        )
    if status_code == 429:
        normalized_code = (error_code or "").lower()
        if normalized_code == "rate_limit_exceeded":
            return (
                "Groq alcanzó el límite gratuito temporal de solicitudes o tokens (429). "
                f"Espera antes de volver a intentarlo o reduce la frecuencia/tamaño de los análisis.{detail}"
            )
        if normalized_code in {
            "insufficient_quota",
            "billing_hard_limit_reached",
            "project_budget_exceeded",
            "organization_budget_exceeded",
        }:
            return (
                "La cuota gratuita de Groq se agotó (429). Espera a que se restablezca el límite o revisa tu plan."
                f"{detail}"
            )
        return (
            f"Groq devolvió un error 429 (código/tipo: {error_code or 'no indicado'}). "
            f"Espera a que se restablezca la cuota gratuita o revisa los límites.{detail}"
        )
    if status_code >= 500:
        return f"Groq no está disponible temporalmente. Intenta de nuevo más tarde.{detail}"
    return (
        f"Groq devolvió un error HTTP {status_code}; revisa la configuración de la cuenta y el modelo."
        f"{detail}"
    )


def read_source_chunks(work_dir: Path, max_total: int = 6_000) -> str:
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
    groq_api_key = get_secret("groq_api_key")
    if not groq_api_key:
        return {
            "configuration_error": "Groq API key not configured",
            "veredicto": "WARNING",
            "resumen": "Groq no está configurado. El análisis se basó únicamente en las herramientas locales disponibles.",
            "flujo_ejecucion": "",
            "hallazgos": [],
            "flujo_mermaid": "graph TD\n  A[Analisis local]",
        }

    source = read_source_chunks(work_dir)
    system = SYSTEM_PROMPT.format(
        CVE_DATA=get_relevant_cve_context(days=7, limit=3),
        WINDOWS_DOCS_SUMMARY=get_windows_docs_summary(max_chars=1_800),
    )
    compact_findings = [
        {
            key: value[:250] if isinstance(value, str) else value
            for key, value in finding.items()
        }
        for finding in previous_findings[:8]
    ]
    user = json.dumps({
        "source_code": source,
        "previous_findings": compact_findings,
    }, ensure_ascii=False)
    payload = {
        "model": GROQ_MODEL,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
        "temperature": 0.1,
        "max_completion_tokens": 1536,
        "response_format": {"type": "json_object"},
    }

    async with httpx.AsyncClient(timeout=60.0) as client:
        for attempt in range(2):
            try:
                response = await client.post(
                    GROQ_CHAT_URL,
                    headers={"Authorization": f"Bearer {groq_api_key}"},
                    json=payload,
                )
                if response.status_code != 200:
                    if response.status_code in {401, 403, 429} or response.status_code >= 500:
                        try:
                            error_body = response.json()
                        except ValueError:
                            error_body = None
                        error = error_body.get("error") if isinstance(error_body, dict) else None
                        error_code = None
                        error_message = None
                        if isinstance(error, dict):
                            code = error.get("code") or error.get("type")
                            message = error.get("message")
                            error_code = code if isinstance(code, str) else None
                            error_message = message if isinstance(message, str) else None
                        if error_message and groq_api_key in error_message:
                            error_message = error_message.replace(groq_api_key, "[clave oculta]")
                        raise GroqConfigurationError(
                            describe_groq_error(
                                response.status_code,
                                error_code,
                                error_message,
                            )
                        )
                    response.raise_for_status()
                data = response.json()
                text = data["choices"][0]["message"]["content"]
                return json.loads(text)
            except GroqConfigurationError:
                raise
            except (httpx.RequestError, httpx.HTTPStatusError, KeyError, ValueError):
                if attempt == 1:
                    raise GroqConfigurationError(
                        "Groq no pudo completar el análisis. Comprueba el acceso al modelo y vuelve a intentarlo."
                    )
