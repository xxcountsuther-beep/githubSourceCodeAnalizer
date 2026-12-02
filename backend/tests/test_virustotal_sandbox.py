import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx

from services.virustotal_sandbox import summarize_sandbox_results


class FakeAsyncClient:
    statuses: dict[str, int] = {}
    requests: list[tuple[str, dict[str, str], object]] = []

    def __init__(self, timeout: float):
        self.timeout = timeout

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return None

    async def post(self, url, headers, files):
        self.requests.append((url, headers, files))
        return self._response(url, {"data": {"id": "analysis-123"}})

    async def get(self, url, headers):
        self.requests.append((url, headers, None))
        if "/analyses/" in url:
            return self._response(url, {"data": {"attributes": {"status": "completed"}}})
        return self._response(url, {
            "data": {
                "attributes": {
                    "sandbox_verdicts": {
                        "engine-a": {"category": "malicious"},
                    },
                },
            },
        })

    def _response(self, url, body):
        status = self.statuses[url.split("?")[0]]
        return httpx.Response(status, json=body, request=httpx.Request("GET", url))


class VirusTotalSandboxTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        FakeAsyncClient.requests = []

    async def test_no_upload_without_explicit_consent(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            work_dir = Path(temp_dir)
            sample = work_dir / "sample.exe"
            sample.write_bytes(b"sample")
            with patch("services.virustotal_sandbox.httpx.AsyncClient", FakeAsyncClient):
                result = await summarize_sandbox_results(
                    work_dir,
                    ["sample.exe"],
                    [{"file": "sample.exe", "severity": "critical"}],
                )

        self.assertFalse(result["available"])
        self.assertIn("no se subieron", result["warning"].lower())
        self.assertEqual(FakeAsyncClient.requests, [])

    async def test_reuses_existing_sandbox_verdict_without_upload(self):
        result = await summarize_sandbox_results(
            Path("."),
            [],
            [{
                "file": "sample.exe",
                "sha256": "abc123",
                "sandbox_verdicts": {"engine-a": {"category": "malicious"}},
            }],
            allow_public_uploads=True,
        )

        self.assertTrue(result["available"])
        self.assertEqual(result["source"], "VirusTotal")
        self.assertEqual(result["reports"][0]["file"], "sample.exe")
        self.assertIn("previamente", result["warning"])

    async def test_uploads_only_after_consent_and_returns_sandbox_verdict(self):
        analysis_url = "https://www.virustotal.com/api/v3/analyses/analysis-123"
        file_url = "https://www.virustotal.com/api/v3/files/af3b"
        FakeAsyncClient.statuses = {
            "https://www.virustotal.com/api/v3/files": 200,
            analysis_url: 200,
            file_url: 200,
        }
        with tempfile.TemporaryDirectory() as temp_dir:
            work_dir = Path(temp_dir)
            sample = work_dir / "sample.exe"
            sample.write_bytes(b"sample")
            with (
                patch("services.virustotal_sandbox.httpx.AsyncClient", FakeAsyncClient),
                patch("services.virustotal_sandbox.get_secret", return_value="vt-test"),
                patch("services.virustotal_sandbox.hashlib.sha256") as mock_sha,
                patch("services.virustotal_sandbox.asyncio.sleep"),
            ):
                mock_sha.return_value.hexdigest.return_value = "af3b"
                result = await summarize_sandbox_results(
                    work_dir,
                    ["sample.exe"],
                    [{"file": "sample.exe", "severity": "critical"}],
                    allow_public_uploads=True,
                )

        self.assertTrue(result["available"])
        self.assertTrue(result["submitted"])
        self.assertEqual(result["reports"][0]["verdicts"]["engine-a"]["category"], "malicious")
        self.assertIn("públicamente", result["warning"].lower())
        self.assertEqual(len(FakeAsyncClient.requests), 3)

    async def test_skips_file_larger_than_upload_limit(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            work_dir = Path(temp_dir)
            sample = work_dir / "sample.exe"
            sample.write_bytes(b"sample")
            with (
                patch("services.virustotal_sandbox.httpx.AsyncClient", FakeAsyncClient),
                patch("services.virustotal_sandbox.MAX_SANDBOX_UPLOAD_SIZE", 1),
                patch("services.virustotal_sandbox.get_secret", return_value="vt-test"),
            ):
                result = await summarize_sandbox_results(
                    work_dir,
                    ["sample.exe"],
                    [{"file": "sample.exe", "severity": "critical"}],
                    allow_public_uploads=True,
                )

        self.assertFalse(result["available"])
        self.assertIn("32 MiB", result["warning"])
        self.assertEqual(FakeAsyncClient.requests, [])


if __name__ == "__main__":
    unittest.main()
