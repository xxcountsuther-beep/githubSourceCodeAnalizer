import asyncio
import hashlib
from pathlib import Path
from typing import Any

import httpx

from runtime_secrets import get_secret

INTERESTING_EXTENSIONS = {
    ".exe", ".dll", ".sys", ".bin", ".scr", ".com",
    ".bat", ".cmd", ".ps1", ".vbs",
}


async def scan_files(work_dir: Path, files: list[str]) -> list[dict[str, Any]]:
    api_key = get_secret("vt_api_key")
    if not api_key:
        return [{"file": "*", "severity": "info", "error": "VirusTotal API key not configured"}]

    results: list[dict[str, Any]] = []
    semaphore = asyncio.Semaphore(1)
    async with httpx.AsyncClient(timeout=30.0) as client:
        for file_name in files:
            path = work_dir / file_name
            if path.suffix.lower() not in INTERESTING_EXTENSIONS or not path.is_file():
                continue
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            async with semaphore:
                await asyncio.sleep(15.0)
                try:
                    response = await client.get(
                        f"https://www.virustotal.com/api/v3/files/{digest}",
                        headers={"x-apikey": api_key},
                    )
                    if response.status_code == 404:
                        results.append({"file": file_name, "sha256": digest, "status": "unknown"})
                        continue
                    response.raise_for_status()
                    stats = response.json()["data"]["attributes"]["last_analysis_stats"]
                    malicious = int(stats.get("malicious", 0))
                    suspicious = int(stats.get("suspicious", 0))
                    severity = "critical" if malicious > 0 else "warning" if suspicious > 3 else "info"
                    results.append({
                        "file": file_name,
                        "sha256": digest,
                        "stats": stats,
                        "severity": severity,
                    })
                except Exception as exc:
                    results.append({"file": file_name, "sha256": digest, "severity": "info", "error": str(exc)})
    return results
