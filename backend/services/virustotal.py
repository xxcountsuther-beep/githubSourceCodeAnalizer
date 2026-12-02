import asyncio
import hashlib
from pathlib import Path
from typing import Any, Awaitable, Callable

import httpx

from runtime_secrets import get_secret

INTERESTING_EXTENSIONS = {
    ".exe", ".dll", ".sys", ".bin", ".scr", ".com",
    ".bat", ".cmd", ".ps1", ".vbs",
}


async def scan_files(
    work_dir: Path,
    files: list[str],
    on_progress: Callable[[int, int], Awaitable[None]] | None = None,
) -> list[dict[str, Any]]:
    api_key = get_secret("vt_api_key")
    if not api_key:
        if on_progress:
            await on_progress(0, 0)
        return [{"file": "*", "severity": "info", "error": "VirusTotal API key not configured"}]

    results: list[dict[str, Any]] = []
    candidates = [
        name for name in files
        if Path(name).suffix.lower() in INTERESTING_EXTENSIONS and (work_dir / name).is_file()
    ]
    if on_progress and not candidates:
        await on_progress(0, 0)
    completed = 0
    last_request_at: float | None = None
    async with httpx.AsyncClient(timeout=30.0) as client:
        for file_name in candidates:
            path = work_dir / file_name
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            try:
                if last_request_at is not None:
                    wait_time = 15.0 - (asyncio.get_running_loop().time() - last_request_at)
                    if wait_time > 0:
                        await asyncio.sleep(wait_time)
                response = await client.get(
                    f"https://www.virustotal.com/api/v3/files/{digest}",
                    headers={"x-apikey": api_key},
                )
                last_request_at = asyncio.get_running_loop().time()
                if response.status_code == 404:
                    results.append({"file": file_name, "sha256": digest, "status": "unknown"})
                else:
                    response.raise_for_status()
                    attributes = response.json()["data"]["attributes"]
                    stats = attributes["last_analysis_stats"]
                    malicious = int(stats.get("malicious", 0))
                    suspicious = int(stats.get("suspicious", 0))
                    severity = "critical" if malicious > 0 else "warning" if suspicious > 3 else "info"
                    results.append({
                        "file": file_name,
                        "sha256": digest,
                        "stats": stats,
                        "severity": severity,
                        "sandbox_verdicts": attributes.get("sandbox_verdicts", {}),
                    })
            except Exception as exc:
                results.append({"file": file_name, "sha256": digest, "severity": "info", "error": str(exc)})
            completed += 1
            if on_progress:
                await on_progress(completed, len(candidates))
    return results
