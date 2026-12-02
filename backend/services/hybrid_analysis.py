import asyncio
from pathlib import Path
from typing import Any

import httpx

from runtime_secrets import get_secret


async def analyze_suspicious_file(work_dir: Path, files: list[str]) -> dict[str, Any]:
    api_key = get_secret("hybrid_api_key")
    if not api_key:
        return {"available": False, "warning": "Sandbox no disponible → análisis manual recomendado"}

    suspicious_extensions = {".exe", ".dll", ".sys", ".scr", ".com", ".ps1", ".bat", ".cmd", ".vbs"}
    candidate = next(
        (work_dir / name for name in files if (work_dir / name).suffix.lower() in suspicious_extensions),
        None,
    )
    if candidate is None or not candidate.is_file():
        return {"available": False, "warning": "No se encontró un binario candidato para sandbox"}

    headers = {"api-key": api_key}
    async with httpx.AsyncClient(timeout=60.0, follow_redirects=True) as client:
        try:
            response = await client.post(
                "https://hybrid-analysis.com/api/v2/files",
                headers=headers,
                files={"file": (candidate.name, candidate.read_bytes())},
            )
            if response.status_code in {403, 401}:
                return {"available": False, "warning": "Sandbox no disponible → análisis manual recomendado"}
            response.raise_for_status()
            payload = response.json()
            report_id = payload.get("job_id") or payload.get("submission_id") or payload.get("id")
            if not report_id:
                return {"available": False, "warning": "Sandbox no disponible → análisis manual recomendado"}

            for _ in range(20):
                await asyncio.sleep(30)
                report_response = await client.get(
                    f"https://hybrid-analysis.com/api/v2/reports/{report_id}",
                    headers=headers,
                )
                report_response.raise_for_status()
                report = report_response.json()
                if report.get("state") == "completed":
                    return {
                        "available": True,
                        "verdict": report.get("verdict"),
                        "malicious_ip": report.get("malicious_ip", []),
                        "malicious_domain": report.get("malicious_domain", []),
                        "mitre_techniques": report.get("mitre_techniques", []),
                        "privacy_warning": "Los archivos enviados a Hybrid Analysis pueden quedar públicos.",
                    }
        except Exception as exc:
            return {"available": False, "warning": "Sandbox no disponible → análisis manual recomendado", "error": str(exc)}
    return {"available": False, "warning": "Sandbox no disponible → tiempo de análisis agotado"}
