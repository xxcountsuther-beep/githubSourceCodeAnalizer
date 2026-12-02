import socket
import struct
from pathlib import Path
from typing import Any

from config import CLAMAV_HOST, CLAMAV_PORT


def scan_bytes_clamd(content: bytes) -> tuple[bool, str | None]:
    with socket.create_connection((CLAMAV_HOST, CLAMAV_PORT), timeout=30.0) as sock:
        sock.sendall(b"zINSTREAM\0")
        for offset in range(0, len(content), 1024 * 1024):
            chunk = content[offset:offset + 1024 * 1024]
            sock.sendall(struct.pack(">I", len(chunk)) + chunk)
        sock.sendall(struct.pack(">I", 0))
        response = b""
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            response += chunk
            if len(chunk) < 4096:
                break
    text = response.decode("utf-8", "replace").strip().strip("\0")
    infected = "FOUND" in text.upper()
    virus_name = None
    if infected:
        marker = ": "
        if marker in text:
            virus_name = text.rsplit(marker, 1)[-1].replace(" FOUND", "").strip()
        else:
            virus_name = text
    return infected, virus_name


async def scan_files(work_dir: Path, files: list[str]) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for file_name in files[:100]:
        path = work_dir / file_name
        if not path.is_file():
            continue
        try:
            infected, virus_name = scan_bytes_clamd(path.read_bytes())
            results.append({
                "file": file_name,
                "infected": infected,
                "virus_name": virus_name,
                "severity": "critical" if infected else "info",
            })
        except Exception as exc:
            results.append({
                "file": file_name,
                "infected": False,
                "virus_name": None,
                "severity": "info",
                "error": str(exc),
            })
    return results
