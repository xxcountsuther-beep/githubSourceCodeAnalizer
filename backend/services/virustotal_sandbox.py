import asyncio
import hashlib
from pathlib import Path
from typing import Any

import httpx

from runtime_secrets import get_secret
from services.virustotal import INTERESTING_EXTENSIONS


VIRUSTOTAL_API = "https://www.virustotal.com/api/v3"
MAX_SANDBOX_UPLOAD_SIZE = 32 * 1024 * 1024
ANALYSIS_POLL_ATTEMPTS = 6
ANALYSIS_POLL_INTERVAL = 5


def _existing_reports(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    reports = []
    for result in results:
        verdicts = result.get("sandbox_verdicts")
        if not isinstance(verdicts, dict) or not verdicts:
            continue
        reports.append({
            "file": result.get("file", ""),
            "sha256": result.get("sha256", ""),
            "verdicts": verdicts,
        })
    return reports


async def summarize_sandbox_results(
    work_dir: Path,
    files: list[str],
    virustotal_results: list[dict[str, Any]],
    allow_public_uploads: bool = False,
) -> dict[str, Any]:
    existing_reports = _existing_reports(virustotal_results)
    if existing_reports:
        return {
            "available": True,
            "source": "VirusTotal",
            "reports": existing_reports,
            "warning": "Veredictos de comportamiento previamente disponibles en VirusTotal.",
        }

    if not allow_public_uploads:
        return {
            "available": False,
            "warning": (
                "VirusTotal no tiene resultados de sandbox para los hashes consultados. "
                "No se subieron ni ejecutaron archivos."
            ),
        }

    api_key = get_secret("vt_api_key")
    if not api_key:
        return {
            "available": False,
            "warning": "No se puede solicitar sandbox: VirusTotal no está configurado.",
        }

    flagged_files = {
        str(result.get("file"))
        for result in virustotal_results
        if result.get("severity") in {"critical", "warning"}
    }
    candidates = [
        name for name in files
        if Path(name).suffix.lower() in INTERESTING_EXTENSIONS
        and (not flagged_files or name in flagged_files)
    ]
    for file_name in candidates:
        candidate = (work_dir / file_name).resolve()
        try:
            candidate.relative_to(work_dir.resolve())
        except ValueError:
            continue
        if not candidate.is_file():
            continue
        size = candidate.stat().st_size
        if size > MAX_SANDBOX_UPLOAD_SIZE:
            return {
                "available": False,
                "warning": (
                    f"No se envió {file_name}: excede el límite de subida gratuita configurado "
                    "de 32 MiB."
                ),
            }

        file_content = candidate.read_bytes()
        digest = hashlib.sha256(file_content).hexdigest()
        headers = {"x-apikey": api_key}
        try:
            async with httpx.AsyncClient(timeout=60.0) as client:
                upload_response = await client.post(
                    f"{VIRUSTOTAL_API}/files",
                    headers=headers,
                    files={"file": (candidate.name, file_content, "application/octet-stream")},
                )
                if upload_response.status_code not in {200, 201}:
                    return {
                        "available": False,
                        "warning": f"VirusTotal no aceptó la subida de {file_name}.",
                        "error": f"VirusTotal upload returned HTTP {upload_response.status_code}.",
                    }
                upload_data = upload_response.json().get("data", {})
                analysis_id = upload_data.get("id")
                if not isinstance(analysis_id, str) or not analysis_id:
                    return {
                        "available": False,
                        "warning": "VirusTotal recibió el archivo, pero no devolvió un identificador de análisis.",
                        "error": "VirusTotal upload response omitted analysis id.",
                    }

                for attempt in range(ANALYSIS_POLL_ATTEMPTS):
                    if attempt:
                        await asyncio.sleep(ANALYSIS_POLL_INTERVAL)
                    analysis_response = await client.get(
                        f"{VIRUSTOTAL_API}/analyses/{analysis_id}",
                        headers=headers,
                    )
                    if analysis_response.status_code != 200:
                        continue
                    status = analysis_response.json().get("data", {}).get("attributes", {}).get("status")
                    if status == "completed":
                        break
                else:
                    return {
                        "available": False,
                        "submitted": True,
                        "sha256": digest,
                        "warning": (
                            "VirusTotal aceptó el archivo y el análisis sigue en curso. "
                            "El informe puede consultarse más tarde en VirusTotal."
                        ),
                    }

                file_response = await client.get(f"{VIRUSTOTAL_API}/files/{digest}", headers=headers)
                if file_response.status_code != 200:
                    return {
                        "available": False,
                        "submitted": True,
                        "sha256": digest,
                        "warning": "VirusTotal completó el análisis, pero el informe de archivo aún no está disponible.",
                    }
                attributes = file_response.json().get("data", {}).get("attributes", {})
                verdicts = attributes.get("sandbox_verdicts")
                if isinstance(verdicts, dict) and verdicts:
                    return {
                        "available": True,
                        "source": "VirusTotal",
                        "submitted": True,
                        "reports": [{
                            "file": file_name,
                            "sha256": digest,
                            "verdicts": verdicts,
                        }],
                        "warning": (
                            "Archivo enviado públicamente a VirusTotal con consentimiento; "
                            "el servicio puede conservarlo y compartirlo."
                        ),
                    }
                return {
                    "available": False,
                    "submitted": True,
                    "sha256": digest,
                    "warning": (
                        "VirusTotal completó el análisis, pero no devolvió resultados de sandbox "
                        "para este archivo."
                    ),
                }
        except httpx.TimeoutException:
            return {
                "available": False,
                "warning": "La comunicación con VirusTotal agotó el tiempo de espera.",
                "error": "VirusTotal sandbox request timed out.",
            }
        except (httpx.RequestError, ValueError):
            return {
                "available": False,
                "warning": "No se pudo completar el análisis de sandbox de VirusTotal.",
                "error": "VirusTotal sandbox request failed.",
            }

    return {
        "available": False,
        "warning": "No se encontró un archivo compatible para enviar a VirusTotal.",
    }
