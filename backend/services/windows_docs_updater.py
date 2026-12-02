import time
from pathlib import Path

import httpx
from bs4 import BeautifulSoup

from config import WINDOWS_DOCS_DIR

DOC_URLS = [
    "https://learn.microsoft.com/en-us/windows/win32/api/",
    "https://learn.microsoft.com/en-us/windows/security/threat-protection/",
    "https://learn.microsoft.com/en-us/windows/win32/secauthz/",
]


async def update_windows_docs(force: bool = False, interval_days: int = 7) -> int:
    WINDOWS_DOCS_DIR.mkdir(parents=True, exist_ok=True)
    marker = WINDOWS_DOCS_DIR / "last_update.txt"
    if not force and marker.exists():
        age_days = (time.time() - marker.stat().st_mtime) / 86400
        if age_days < interval_days:
            return 0

    downloaded = 0
    async with httpx.AsyncClient(timeout=45.0, follow_redirects=True) as client:
        for index, url in enumerate(DOC_URLS):
            try:
                response = await client.get(url)
                response.raise_for_status()
                soup = BeautifulSoup(response.text, "html.parser")
                for tag in soup(["script", "style", "nav", "footer", "header"]):
                    tag.decompose()
                text = "\n".join(line.strip() for line in soup.get_text("\n").splitlines() if line.strip())
                (WINDOWS_DOCS_DIR / f"windows_doc_{index}.txt").write_text(text[:100_000], encoding="utf-8")
                downloaded += 1
            except Exception:
                continue
    if downloaded:
        marker.write_text(str(time.time()), encoding="utf-8")
    return downloaded


def get_windows_docs_summary(max_chars: int = 40_000) -> str:
    parts = []
    for path in sorted(WINDOWS_DOCS_DIR.glob("*.txt")):
        if path.name == "last_update.txt":
            continue
        parts.append(path.read_text(encoding="utf-8", errors="replace"))
    return "\n".join(parts)[:max_chars]
