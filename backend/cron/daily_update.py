import asyncio
import logging
import os
import sys
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from services.cve_updater import update_cves
from services.windows_docs_updater import update_windows_docs


async def run_daily_update() -> None:
    logging.info("=== Daily update: %s ===", datetime.utcnow())
    new_cves = await update_cves()
    logging.info("CVEs nuevos: %s", new_cves)
    await update_windows_docs(force=False, interval_days=7)
    logging.info("=== Daily update complete ===")


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    asyncio.run(run_daily_update())
