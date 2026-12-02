import os
from pathlib import Path

WORK_DIR = Path(os.getenv("WORK_DIR", "/tmp/scans"))
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:////data/cve_cache.db")
DATABASE_PATH = Path(os.getenv("DATABASE_PATH", "/data/cve_cache.db"))
SEMGREP_RULES_DIR = Path(os.getenv("SEMGREP_RULES_DIR", "/data/semgrep_rules"))
WINDOWS_DOCS_DIR = Path(os.getenv("WINDOWS_DOCS_DIR", "/data/windows_docs"))
MAX_UPLOAD_SIZE = 50 * 1024 * 1024

GROQ_MODEL = os.getenv("GROQ_MODEL", "openai/gpt-oss-120b")
CLAMAV_HOST = os.getenv("CLAMAV_HOST", "clamav")
CLAMAV_PORT = int(os.getenv("CLAMAV_PORT", "3310"))
FRONTEND_ORIGINS = [
    origin.strip()
    for origin in os.getenv("FRONTEND_ORIGINS", "http://localhost:3000").split(",")
    if origin.strip()
]

for directory in (WORK_DIR, DATABASE_PATH.parent, SEMGREP_RULES_DIR, WINDOWS_DOCS_DIR):
    directory.mkdir(parents=True, exist_ok=True)
