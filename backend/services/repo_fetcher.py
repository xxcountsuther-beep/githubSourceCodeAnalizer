import asyncio
import shutil
import subprocess
import uuid
import zipfile
from pathlib import Path
from urllib.parse import urlparse

from config import WORK_DIR


EXCLUDED_DIRS = {".git", "node_modules", "__pycache__", "vendor", "dist", "build"}


def create_job() -> tuple[str, Path]:
    job_id = str(uuid.uuid4())
    work_dir = WORK_DIR / job_id
    work_dir.mkdir(parents=True, exist_ok=True)
    return job_id, work_dir


def is_github_url(url: str) -> bool:
    parsed = urlparse(url.strip())
    if parsed.scheme not in {"http", "https"}:
        return False
    return parsed.hostname in {"github.com", "www.github.com"}


async def fetch_github(url: str, work_dir: Path) -> tuple[list[str], list[str]]:
    if not is_github_url(url):
        raise ValueError("Only GitHub HTTPS/HTTP URLs are accepted")
    allowed = url.strip().replace(";", "").replace("&", "")
    process = await asyncio.create_subprocess_exec(
        "git", "clone", "--depth", "1", "--", allowed, str(work_dir),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await process.communicate()
    if process.returncode != 0:
        raise RuntimeError((stderr or stdout).decode("utf-8", "replace").strip())

    git_dir = work_dir / ".git"
    if git_dir.exists():
        shutil.rmtree(git_dir)
    warnings = list_submodules(work_dir)
    return list_files(work_dir), warnings


def list_submodules(work_dir: Path) -> list[str]:
    submodule_file = work_dir / ".gitmodules"
    if submodule_file.exists():
        return ["Repository contains submodules: .gitmodules present"]
    return []


def extract_zip(zip_path: Path, work_dir: Path) -> list[str]:
    root = work_dir.resolve()
    with zipfile.ZipFile(zip_path) as archive:
        for member in archive.infolist():
            target = (work_dir / member.filename).resolve()
            if target != root and root not in target.parents:
                raise ValueError("ZIP contains an unsafe path")
        archive.extractall(work_dir)
    return list_files(work_dir)


def list_files(work_dir: Path) -> list[str]:
    files: list[str] = []
    for path in work_dir.rglob("*"):
        if not path.is_file():
            continue
        if any(part in EXCLUDED_DIRS for part in path.parts):
            continue
        files.append(str(path.relative_to(work_dir)))
    return files


def cleanup_job(work_dir: Path) -> None:
    shutil.rmtree(work_dir, ignore_errors=True)
