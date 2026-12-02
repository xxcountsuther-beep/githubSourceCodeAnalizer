import asyncio
from typing import Any

import httpx

from config import GROQ_MODEL
from services.groq_analyzer import describe_groq_error


GROQ_CHAT_URL = "https://api.groq.com/openai/v1/chat/completions"
VIRUSTOTAL_FILE_URL = "https://www.virustotal.com/api/v3/files/e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
NVD_CVE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def _error_detail(response: httpx.Response) -> tuple[str | None, str | None]:
    try:
        body = response.json()
    except ValueError:
        return None, None
    error = body.get("error") if isinstance(body, dict) else None
    if not isinstance(error, dict):
        return None, None
    code = error.get("code") or error.get("type")
    message = error.get("message")
    return (
        code if isinstance(code, str) else None,
        message if isinstance(message, str) else None,
    )


async def _check_groq(api_key: str) -> dict[str, Any]:
    try:
        async with httpx.AsyncClient(timeout=20.0) as client:
            response = await client.post(
                GROQ_CHAT_URL,
                headers={"Authorization": f"Bearer {api_key}"},
                json={
                    "model": GROQ_MODEL,
                    "messages": [{"role": "user", "content": "Responde únicamente: OK"}],
                    "max_completion_tokens": 5,
                },
            )
        if response.status_code == 200:
            return {"valid": True, "message": f"Conexión y modelo gratuito {GROQ_MODEL} disponibles."}
        code, message = _error_detail(response)
        if message and api_key in message:
            message = message.replace(api_key, "[clave oculta]")
        return {
            "valid": False,
            "message": describe_groq_error(response.status_code, code, message),
        }
    except httpx.TimeoutException:
        return {"valid": False, "message": "Groq no respondió a tiempo; intenta verificarlo de nuevo."}
    except httpx.RequestError:
        return {"valid": False, "message": "No se pudo conectar con Groq; revisa la conexión de red."}


async def _check_virustotal(api_key: str) -> dict[str, Any]:
    try:
        async with httpx.AsyncClient(timeout=20.0) as client:
            response = await client.get(
                VIRUSTOTAL_FILE_URL,
                headers={"x-apikey": api_key},
            )
        if response.status_code in {200, 404}:
            return {"valid": True, "message": "API key aceptada por VirusTotal."}
        if response.status_code in {401, 403}:
            message = "VirusTotal rechazó la clave; comprueba que sea válida y esté activa."
        elif response.status_code == 429:
            message = "VirusTotal alcanzó su límite de solicitudes; espera y vuelve a verificar."
        else:
            message = f"VirusTotal devolvió HTTP {response.status_code}; no se pudo validar la clave."
        return {"valid": False, "message": message}
    except httpx.TimeoutException:
        return {"valid": False, "message": "VirusTotal no respondió a tiempo; intenta verificarlo de nuevo."}
    except httpx.RequestError:
        return {"valid": False, "message": "No se pudo conectar con VirusTotal; revisa la conexión de red."}


async def _check_nvd(api_key: str) -> dict[str, Any]:
    try:
        async with httpx.AsyncClient(timeout=20.0) as client:
            response = await client.get(
                NVD_CVE_URL,
                params={"cveId": "CVE-2021-44228"},
                headers={"apiKey": api_key},
            )
        if response.status_code == 200:
            return {
                "valid": True,
                "message": (
                    "NVD respondió correctamente. La API también permite acceso público, "
                    "por lo que este test confirma conectividad, no de forma inequívoca la validez de la clave."
                ),
            }
        if response.status_code in {401, 403}:
            message = "NVD rechazó la clave; comprueba que sea válida y esté activa."
        elif response.status_code == 429:
            message = "NVD alcanzó su límite de solicitudes; espera y vuelve a verificar."
        else:
            message = f"NVD devolvió HTTP {response.status_code}; no se pudo validar la clave."
        return {"valid": False, "message": message}
    except httpx.TimeoutException:
        return {"valid": False, "message": "NVD no respondió a tiempo; intenta verificarlo de nuevo."}
    except httpx.RequestError:
        return {"valid": False, "message": "No se pudo conectar con NVD; revisa la conexión de red."}


async def validate_api_keys(
    groq_api_key: str,
    vt_api_key: str,
    nvd_api_key: str = "",
) -> dict[str, dict[str, Any]]:
    checks: dict[str, dict[str, Any]] = {}
    tasks: dict[str, Any] = {
        "groq": _check_groq(groq_api_key),
        "virustotal": _check_virustotal(vt_api_key),
    }
    if nvd_api_key:
        tasks["nvd"] = _check_nvd(nvd_api_key)
    else:
        checks["nvd"] = {"valid": True, "skipped": True, "message": "Opcional; no configurada."}

    names = list(tasks)
    results = await asyncio.gather(*(tasks[name] for name in names))
    checks.update(dict(zip(names, results)))
    return checks
