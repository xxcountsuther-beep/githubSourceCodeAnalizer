import unittest
from unittest.mock import patch

import httpx
from pydantic import SecretStr

import main
from models import RuntimeApiKeys
from runtime_secrets import clear_secrets, get_secret, set_secrets
from services import api_validator


class FakeAsyncClient:
    statuses: dict[str, int] = {}
    requests: list[tuple[str, dict[str, str], dict[str, object] | None]] = []

    def __init__(self, timeout: float):
        self.timeout = timeout

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return None

    async def post(self, url, headers, json):
        self.requests.append((url, headers, json))
        return self._response(url)

    async def get(self, url, headers, params=None):
        self.requests.append((url, headers, params))
        return self._response(url)

    def _response(self, url):
        status = self.statuses[url]
        body = {"error": {"code": "rate_limit_exceeded", "message": "Rate limit"}} if status == 429 else {}
        return httpx.Response(status, json=body, request=httpx.Request("GET", url))


class ApiValidatorTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        FakeAsyncClient.requests = []

    async def test_accepts_valid_keys_and_skips_optional_nvd(self):
        FakeAsyncClient.statuses = {
            api_validator.GROQ_CHAT_URL: 200,
            api_validator.VIRUSTOTAL_FILE_URL: 404,
        }
        with patch("services.api_validator.httpx.AsyncClient", FakeAsyncClient):
            checks = await api_validator.validate_api_keys("groq-test", "vt-test")

        self.assertTrue(checks["groq"]["valid"])
        self.assertTrue(checks["virustotal"]["valid"])
        self.assertTrue(checks["nvd"]["skipped"])
        self.assertEqual(len(FakeAsyncClient.requests), 2)

    async def test_rejects_failed_providers_and_nvd_key(self):
        FakeAsyncClient.statuses = {
            api_validator.GROQ_CHAT_URL: 429,
            api_validator.VIRUSTOTAL_FILE_URL: 401,
            api_validator.NVD_CVE_URL: 403,
        }
        with patch("services.api_validator.httpx.AsyncClient", FakeAsyncClient):
            checks = await api_validator.validate_api_keys("groq-test", "vt-test", "nvd-test")

        self.assertFalse(checks["groq"]["valid"])
        self.assertIn("límite gratuito", checks["groq"]["message"].lower())
        self.assertFalse(checks["virustotal"]["valid"])
        self.assertFalse(checks["nvd"]["valid"])
        self.assertEqual(len(FakeAsyncClient.requests), 3)

    async def test_provider_keys_use_their_expected_auth_headers(self):
        FakeAsyncClient.statuses = {
            api_validator.GROQ_CHAT_URL: 200,
            api_validator.VIRUSTOTAL_FILE_URL: 404,
            api_validator.NVD_CVE_URL: 200,
        }
        with patch("services.api_validator.httpx.AsyncClient", FakeAsyncClient):
            await api_validator.validate_api_keys("groq-test", "vt-test", "nvd-test")

        headers = {url: request_headers for url, request_headers, _ in FakeAsyncClient.requests}
        self.assertEqual(headers[api_validator.GROQ_CHAT_URL]["Authorization"], "Bearer groq-test")
        self.assertEqual(headers[api_validator.VIRUSTOTAL_FILE_URL]["x-apikey"], "vt-test")
        self.assertEqual(headers[api_validator.NVD_CVE_URL]["apiKey"], "nvd-test")

    async def test_keys_are_stored_only_after_every_required_check_passes(self):
        keys = RuntimeApiKeys(
            groq_api_key=SecretStr("groq-test"),
            vt_api_key=SecretStr("vt-test"),
        )
        failed_checks = {
            "groq": {"valid": False, "message": "rejected"},
            "virustotal": {"valid": True, "message": "accepted"},
            "nvd": {"valid": True, "skipped": True, "message": "optional"},
        }
        set_secrets({"groq_api_key": "old-groq", "vt_api_key": "old-vt"})
        try:
            with patch("main.validate_api_keys", return_value=failed_checks):
                result = await main.configure_api_keys(keys)
            self.assertFalse(result["ready"])
            self.assertEqual(get_secret("groq_api_key"), "")
            self.assertEqual(get_secret("vt_api_key"), "")

            passed_checks = {
                name: {"valid": True, "message": "accepted"}
                for name in failed_checks
            }
            with patch("main.validate_api_keys", return_value=passed_checks):
                result = await main.configure_api_keys(keys)
            self.assertTrue(result["ready"])
            self.assertEqual(get_secret("groq_api_key"), "groq-test")
            self.assertEqual(get_secret("vt_api_key"), "vt-test")
        finally:
            clear_secrets()


if __name__ == "__main__":
    unittest.main()
