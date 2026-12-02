import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx

from config import DATABASE_PATH
from runtime_secrets import get_secret


def init_database() -> None:
    DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(DATABASE_PATH) as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS cves (
                id TEXT PRIMARY KEY,
                description TEXT,
                cvss_v3_score REAL,
                cvss_v3_severity TEXT,
                cwe TEXT,
                published_date TEXT,
                last_modified TEXT,
                affected_products TEXT,
                mitre_techniques TEXT
            )
        """)
        connection.execute("CREATE INDEX IF NOT EXISTS idx_cves_severity ON cves(cvss_v3_severity)")
        connection.execute("CREATE INDEX IF NOT EXISTS idx_cves_date ON cves(published_date)")
        connection.execute("""
            CREATE TABLE IF NOT EXISTS scan_history (
                job_id TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                report_json TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
        """)
        connection.commit()


async def update_cves() -> int:
    init_database()
    now = datetime.now(timezone.utc)
    yesterday = now - timedelta(days=1)
    params = {
        "lastModStartDate": yesterday.strftime("%Y-%m-%dT%H:%M:%S.000"),
        "lastModEndDate": now.strftime("%Y-%m-%dT%H:%M:%S.999"),
    }
    nvd_api_key = get_secret("nvd_api_key")
    headers = {"apiKey": nvd_api_key} if nvd_api_key else {}
    count = 0
    try:
        async with httpx.AsyncClient(timeout=60.0) as client:
            response = await client.get(
                "https://services.nvd.nist.gov/rest/json/cves/2.0",
                params=params,
                headers=headers,
            )
            response.raise_for_status()
            payload = response.json()
        with sqlite3.connect(DATABASE_PATH) as connection:
            for item in payload.get("vulnerabilities", []):
                cve = item["cve"]
                cve_id = cve["id"]
                descriptions = cve.get("descriptions", [])
                description = next((d["value"] for d in descriptions if d.get("lang") == "en"), "")
                metrics = cve.get("metrics", {})
                cvss_data = {}
                if metrics.get("cvssMetricV31"):
                    cvss_data = metrics["cvssMetricV31"][0].get("cvssData", {})
                elif metrics.get("cvssMetricV30"):
                    cvss_data = metrics["cvssMetricV30"][0].get("cvssData", {})
                score = float(cvss_data.get("baseScore") or 0)
                severity = cvss_data.get("baseSeverity") or "UNKNOWN"
                cwe_values = []
                for weakness in cve.get("weaknesses", []):
                    cwe_values.extend(d["value"] for d in weakness.get("description", []) if d.get("value"))
                products = []
                for node in cve.get("configurations", []):
                    for affected in node.get("nodes", []):
                        for match in affected.get("cpeMatch", []):
                            if match.get("criteria"):
                                products.append(match["criteria"])
                connection.execute(
                    """
                    INSERT OR REPLACE INTO cves
                    (id, description, cvss_v3_score, cvss_v3_severity, cwe,
                     published_date, last_modified, affected_products, mitre_techniques)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        cve_id, description, score, severity, json.dumps(sorted(set(cwe_values))),
                        cve.get("published"), cve.get("lastModified"),
                        json.dumps(products[:100]), json.dumps([]),
                    ),
                )
                count += 1
            connection.commit()
    except Exception:
        init_database()
    return count


def get_recent_cves(days: int = 7) -> list[dict[str, Any]]:
    init_database()
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    with sqlite3.connect(DATABASE_PATH) as connection:
        connection.row_factory = sqlite3.Row
        rows = connection.execute(
            "SELECT * FROM cves WHERE published_date >= ? ORDER BY published_date DESC",
            (cutoff,),
        ).fetchall()
    return [dict(row) for row in rows]


def save_scan_status(job_id: str, status: dict[str, Any]) -> None:
    init_database()
    now = datetime.now(timezone.utc).isoformat()
    with sqlite3.connect(DATABASE_PATH) as connection:
        connection.execute(
            """
            INSERT INTO scan_history (job_id, status, report_json, created_at, updated_at)
            VALUES (?, ?, NULL, ?, ?)
            ON CONFLICT(job_id) DO UPDATE SET
                status = excluded.status,
                updated_at = excluded.updated_at
            """,
            (job_id, json.dumps(status, ensure_ascii=False), now, now),
        )
        connection.commit()


def save_scan_report(job_id: str, status: dict[str, Any], report: dict[str, Any]) -> None:
    init_database()
    now = datetime.now(timezone.utc).isoformat()
    with sqlite3.connect(DATABASE_PATH) as connection:
        connection.execute(
            """
            INSERT INTO scan_history (job_id, status, report_json, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(job_id) DO UPDATE SET
                status = excluded.status,
                report_json = excluded.report_json,
                updated_at = excluded.updated_at
            """,
            (job_id, json.dumps(status, ensure_ascii=False), json.dumps(report, ensure_ascii=False), now, now),
        )
        connection.commit()


def load_scan_status(job_id: str) -> dict[str, Any] | None:
    init_database()
    with sqlite3.connect(DATABASE_PATH) as connection:
        row = connection.execute(
            "SELECT status FROM scan_history WHERE job_id = ?", (job_id,)
        ).fetchone()
    return json.loads(row[0]) if row else None


def load_scan_report(job_id: str) -> dict[str, Any] | None:
    init_database()
    with sqlite3.connect(DATABASE_PATH) as connection:
        row = connection.execute(
            "SELECT report_json FROM scan_history WHERE job_id = ?", (job_id,)
        ).fetchone()
    return json.loads(row[0]) if row and row[0] else None


def list_scan_history(limit: int = 50) -> list[dict[str, Any]]:
    init_database()
    with sqlite3.connect(DATABASE_PATH) as connection:
        connection.row_factory = sqlite3.Row
        rows = connection.execute(
            """
            SELECT job_id, status, report_json IS NOT NULL AS completed,
                   created_at, updated_at
            FROM scan_history
            ORDER BY updated_at DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [dict(row) for row in rows]


def get_relevant_cve_context(days: int = 7, limit: int = 100) -> str:
    relevant_cwes = {"CWE-250", "CWE-748", "CWE-925", "CWE-200", "CWE-78", "CWE-502"}
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    init_database()
    with sqlite3.connect(DATABASE_PATH) as connection:
        connection.row_factory = sqlite3.Row
        rows = connection.execute(
            "SELECT * FROM cves WHERE published_date >= ? ORDER BY cvss_v3_score DESC LIMIT 500",
            (cutoff,),
        ).fetchall()
    selected = []
    for row in rows:
        cwes = json.loads(row["cwe"] or "[]")
        if not relevant_cwes.intersection(set(cwes)):
            continue
        selected.append({
            "id": row["id"],
            "description": row["description"],
            "cvss_v3_score": row["cvss_v3_score"],
            "cvss_v3_severity": row["cvss_v3_severity"],
            "cwe": cwes,
        })
        if len(selected) >= limit:
            break
    return json.dumps(selected, ensure_ascii=False)
