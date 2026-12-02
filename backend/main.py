import asyncio
import shutil
import sqlite3
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from fastapi import BackgroundTasks, FastAPI, File, HTTPException, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware

from config import FRONTEND_ORIGINS, MAX_UPLOAD_SIZE, WORK_DIR
from models import RuntimeApiKeys
from runtime_secrets import clear_secrets, configured_status, get_secret, set_secrets
from services.clamav_scanner import scan_files as scan_clamav
from services.cve_updater import (
    init_database,
    get_recent_cves,
    load_scan_report,
    load_scan_status,
    list_scan_history,
    save_scan_report,
    save_scan_status,
    update_cves,
)
from services.groq_analyzer import analyze_repository
from services.api_validator import validate_api_keys
from services.virustotal_sandbox import summarize_sandbox_results
from services.repo_fetcher import cleanup_job, create_job, extract_zip, fetch_github
from services.report_builder import build_report
from services.semgrep_scanner import scan_repository
from services.virustotal import scan_files as scan_virustotal
from services.windows_docs_updater import update_windows_docs

scheduler = AsyncIOScheduler()
jobs: dict[str, dict[str, Any]] = {}


@scheduler.scheduled_job("cron", hour=0, minute=0)
async def daily_job() -> None:
    await update_cves()
    await update_windows_docs(force=False, interval_days=7)


async def cleanup_old_scans() -> None:
    cutoff = time.time() - 3600
    if not WORK_DIR.exists():
        return
    for child in WORK_DIR.iterdir():
        if child.is_dir() and child.stat().st_mtime < cutoff:
            shutil.rmtree(child, ignore_errors=True)


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_database()
    clear_secrets()
    scheduler.start()
    scheduler.add_job(cleanup_old_scans, "interval", hours=1)
    try:
        yield
    finally:
        scheduler.shutdown(wait=False)
        clear_secrets()


app = FastAPI(title="Security Scanner Web", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=FRONTEND_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def set_status(job_id: str, phase: str, progress: int, done: bool = False, error: str | None = None) -> None:
    jobs[job_id]["status"] = {
        "job_id": job_id,
        "phase": phase,
        "progress": progress,
        "done": done,
        "error": error,
    }
    save_scan_status(job_id, jobs[job_id]["status"])


async def run_scan(
    job_id: str,
    work_dir: Path,
    files: list[str],
    warnings: list[str] | None = None,
    allow_public_uploads: bool = False,
) -> None:
    phase_errors: list[dict[str, str]] = []
    warnings = warnings or []

    set_status(job_id, "clamav_vt", 10)
    clamav_total = min(len(files), 100)
    vt_total = sum(
        1 for name in files
        if Path(name).suffix.lower() in {".exe", ".dll", ".sys", ".bin", ".scr", ".com", ".bat", ".cmd", ".ps1", ".vbs"}
        and (work_dir / name).is_file()
    )
    completed_units = {"clamav": 0, "virustotal": 0}
    total_units = {"clamav": clamav_total, "virustotal": vt_total}

    async def report_parallel_progress(scanner: str, completed: int, total: int) -> None:
        completed_units[scanner] = completed
        if total == 0:
            total_units[scanner] = 0
        fractions = [
            1.0 if total_units[name] == 0 else completed_units[name] / total_units[name]
            for name in ("clamav", "virustotal")
        ]
        progress = 10 + round(25 * sum(fractions) / len(fractions))
        current_progress = jobs[job_id]["status"]["progress"]
        if progress > current_progress:
            set_status(job_id, "clamav_vt", progress)

    clamav_task = asyncio.create_task(
        scan_clamav(
            work_dir,
            files,
            on_progress=lambda completed, total: report_parallel_progress("clamav", completed, total),
        )
    )
    vt_task = asyncio.create_task(
        scan_virustotal(
            work_dir,
            files,
            on_progress=lambda completed, total: report_parallel_progress("virustotal", completed, total),
        )
    )
    clamav, virustotal = await asyncio.gather(clamav_task, vt_task, return_exceptions=True)
    if isinstance(clamav, Exception):
        clamav_error = str(clamav)
        clamav = []
        phase_errors.append({"phase": "clamav", "message": clamav_error})
    if isinstance(virustotal, Exception):
        virustotal_error = str(virustotal)
        virustotal = []
        phase_errors.append({"phase": "virustotal", "message": virustotal_error})
    elif any(item.get("error") for item in virustotal):
        phase_errors.append({
            "phase": "virustotal",
            "message": next(item["error"] for item in virustotal if item.get("error")),
        })
    if any(item.get("error") for item in clamav):
        phase_errors.append({
            "phase": "clamav",
            "message": next(item["error"] for item in clamav if item.get("error")),
        })

    set_status(job_id, "semgrep", 40)
    try:
        semgrep = await scan_repository(work_dir)
    except Exception as exc:
        semgrep = []
        phase_errors.append({"phase": "semgrep", "message": str(exc)})

    set_status(job_id, "groq", 65)
    previous = clamav + virustotal + semgrep
    try:
        llm = await analyze_repository(work_dir, previous)
    except Exception as exc:
        llm = {
            "veredicto": "WARNING",
            "resumen": f"Groq no pudo analizar el proyecto: {exc} Se conservaron los hallazgos locales.",
            "hallazgos": [],
            "flujo_mermaid": "graph TD\n  A[Analisis local]",
        }
        phase_errors.append({"phase": "groq", "message": str(exc)})
    else:
        if llm.get("configuration_error"):
            phase_errors.append({"phase": "groq", "message": llm["configuration_error"]})

    set_status(job_id, "sandbox", 85)
    has_critical = (
        any(item.get("infected") for item in clamav)
        or any(item.get("severity") == "critical" for item in virustotal)
        or any(item.get("severidad") == "critical" for item in semgrep)
        or llm.get("veredicto") == "CRITICAL"
    )
    sandbox: dict[str, Any] = {"available": False, "warning": "Sandbox no ejecutado"}
    if has_critical:
        sandbox = await summarize_sandbox_results(
            work_dir,
            files,
            virustotal,
            allow_public_uploads=allow_public_uploads,
        )
        if sandbox.get("error"):
            phase_errors.append({"phase": "sandbox", "message": sandbox["error"]})

    report = build_report(
        job_id, clamav, virustotal, semgrep, llm, sandbox, warnings, phase_errors
    )
    jobs[job_id]["report"] = report.model_dump(mode="json")
    set_status(job_id, "complete", 100, done=True)
    save_scan_report(job_id, jobs[job_id]["status"], jobs[job_id]["report"])
    await asyncio.sleep(0)
    asyncio.create_task(schedule_cleanup(work_dir))


async def schedule_cleanup(work_dir: Path) -> None:
    await asyncio.sleep(3600)
    cleanup_job(work_dir)


@app.post("/api/scan")
async def start_scan(
    background_tasks: BackgroundTasks,
    request: Request,
    file: UploadFile | None = File(default=None),
):
    repo_url: str | None = None
    allow_public_uploads = False
    content_type = request.headers.get("content-type", "")
    if "application/json" in content_type:
        payload = await request.json()
        repo_url = payload.get("repo_url")
        allow_public_uploads = payload.get("allow_public_uploads") is True
    elif "multipart/form-data" in content_type:
        form = await request.form()
        repo_url = form.get("repo_url")
        allow_public_uploads = str(form.get("allow_public_uploads", "")).lower() == "true"

    if not repo_url and not file:
        raise HTTPException(status_code=400, detail="Provide repo_url or ZIP file")

    job_id, work_dir = create_job()
    jobs[job_id] = {"status": {"job_id": job_id, "phase": "ingestion", "progress": 5, "done": False, "error": None}}
    save_scan_status(job_id, jobs[job_id]["status"])
    warnings: list[str] = []
    uploaded_zip: Path | None = None

    if file is not None:
        if not file.filename or not file.filename.lower().endswith(".zip"):
            cleanup_job(work_dir)
            raise HTTPException(status_code=400, detail="Only ZIP files are accepted")
        uploaded_zip = work_dir / "upload.zip"
        written = 0
        with uploaded_zip.open("wb") as output:
            while chunk := await file.read(1024 * 1024):
                written += len(chunk)
                if written > MAX_UPLOAD_SIZE:
                    cleanup_job(work_dir)
                    raise HTTPException(status_code=413, detail="ZIP exceeds the maximum upload size")
                output.write(chunk)

    async def ingest_and_run() -> None:
        try:
            if repo_url:
                files, submodule_warnings = await fetch_github(repo_url, work_dir)
                warnings.extend(submodule_warnings)
            else:
                if uploaded_zip is None:
                    raise ValueError("Uploaded ZIP is missing")
                files = extract_zip(uploaded_zip, work_dir)
                uploaded_zip.unlink(missing_ok=True)
            await run_scan(
                job_id,
                work_dir,
                files,
                warnings,
                allow_public_uploads=allow_public_uploads,
            )
        except Exception as exc:
            set_status(job_id, "error", 100, done=True, error=str(exc))

    background_tasks.add_task(ingest_and_run)
    return {"job_id": job_id}


@app.get("/api/scan/{job_id}/status")
async def scan_status(job_id: str) -> dict[str, Any]:
    if job_id not in jobs:
        persisted = load_scan_status(job_id)
        if persisted is None:
            raise HTTPException(status_code=404, detail="Scan job not found")
        return persisted
    return jobs[job_id]["status"]


@app.get("/api/scan/{job_id}/report")
async def scan_report(job_id: str) -> dict[str, Any]:
    if job_id not in jobs:
        persisted_report = load_scan_report(job_id)
        if persisted_report is None:
            raise HTTPException(status_code=404, detail="Scan job not found")
        return persisted_report
    if not jobs[job_id]["status"]["done"]:
        raise HTTPException(status_code=202, detail="Scan is still running")
    return jobs[job_id].get("report", {})


@app.get("/api/cves/recent")
async def recent_cves(days: int = 7) -> list[dict[str, Any]]:
    return get_recent_cves(days=min(max(days, 1), 365))


@app.get("/api/scans")
async def scan_history(limit: int = 50) -> list[dict[str, Any]]:
    return list_scan_history(limit=min(max(limit, 1), 500))


@app.get("/health")
async def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "apis": {
            "virustotal": bool(get_secret("vt_api_key")),
            "groq": bool(get_secret("groq_api_key")),
            "nvd": bool(get_secret("nvd_api_key")),
        },
    }


@app.get("/api/config/status")
async def api_config_status() -> dict[str, Any]:
    configured = configured_status()
    return {
        "ready": configured.get("groq_api_key", False) and configured.get("vt_api_key", False),
        "configured": {
            "groq": configured.get("groq_api_key", False),
            "virustotal": configured.get("vt_api_key", False),
            "nvd": configured.get("nvd_api_key", False),
        },
    }


@app.post("/api/config")
async def configure_api_keys(keys: RuntimeApiKeys) -> dict[str, Any]:
    groq_api_key = keys.groq_api_key.get_secret_value().strip()
    vt_api_key = keys.vt_api_key.get_secret_value().strip()
    if not groq_api_key or not vt_api_key:
        raise HTTPException(status_code=422, detail="Groq y VirusTotal requieren una API key.")
    nvd_api_key = keys.nvd_api_key.get_secret_value().strip()
    clear_secrets()
    checks = await validate_api_keys(
        groq_api_key,
        vt_api_key,
        nvd_api_key,
    )
    if not all(check["valid"] for check in checks.values()):
        return {
            "ready": False,
            "configured": {
                "groq": False,
                "virustotal": False,
                "nvd": False,
            },
            "checks": checks,
        }
    set_secrets({
        "groq_api_key": groq_api_key,
        "vt_api_key": vt_api_key,
        "nvd_api_key": nvd_api_key,
    })
    return {**await api_config_status(), "checks": checks}
