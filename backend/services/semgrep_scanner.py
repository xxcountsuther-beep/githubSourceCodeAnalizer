import asyncio
import json
from pathlib import Path
from typing import Any

from config import SEMGREP_RULES_DIR


async def scan_repository(work_dir: Path) -> list[dict[str, Any]]:
    configs = [
        SEMGREP_RULES_DIR / "owasp_top10.yaml",
        SEMGREP_RULES_DIR / "cwe_top25.yaml",
        SEMGREP_RULES_DIR / "windows_security.yaml",
    ]
    args = ["semgrep", "scan", "--json", "--error"]
    for config in configs:
        if config.exists():
            args.extend(["--config", str(config)])
    args.append(str(work_dir))

    process = await asyncio.create_subprocess_exec(
        *args,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await process.communicate()
    if not stdout:
        raise RuntimeError((stderr or b"Semgrep produced no output").decode("utf-8", "replace"))

    try:
        payload = json.loads(stdout.decode("utf-8", "replace"))
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Semgrep returned invalid JSON: {exc}") from exc

    findings: list[dict[str, Any]] = []
    severity_map = {"ERROR": "critical", "WARNING": "warning", "INFO": "info"}
    for item in payload.get("results", []):
        extra = item.get("extra", {})
        metadata = extra.get("metadata", {})
        findings.append({
            "archivo": item.get("path", ""),
            "linea": item.get("start", {}).get("line", 0),
            "tipo": "other",
            "severidad": severity_map.get(extra.get("severity", "INFO").upper(), "info"),
            "descripcion": extra.get("message", item.get("check_id", "")),
            "api_windows": item.get("check_id"),
            "cve_asociado": None,
            "mitre_attack": metadata.get("mitre"),
            "recomendacion": "Revisa y elimina el patrón inseguro o limita su uso a código confiable.",
            "check_id": item.get("check_id"),
            "metadata": metadata,
        })
    return findings
