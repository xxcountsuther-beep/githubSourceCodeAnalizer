import json as json_module
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx

from services import groq_analyzer


class FakeGroqClient:
    requests: list[tuple[str, dict[str, str], dict[str, object]]] = []

    def __init__(self, timeout: float):
        self.timeout = timeout

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return None

    async def post(self, url, headers, json):
        self.requests.append((url, headers, json))
        body = {
            "choices": [{
                "message": {
                    "content": json_module.dumps({
                        "veredicto": "LIMPIO",
                        "resumen": "Análisis completado.",
                        "hallazgos": [],
                        "flujo_mermaid": "graph TD\n  A[Inicio]",
                    }),
                },
            }],
        }
        return httpx.Response(200, json=body, request=httpx.Request("POST", url))


class GroqAnalyzerTests(unittest.IsolatedAsyncioTestCase):
    async def test_sends_bearer_key_to_groq_and_parses_the_report(self):
        fake_client = FakeGroqClient
        fake_client.requests = []
        with tempfile.TemporaryDirectory() as temp_dir:
            Path(temp_dir, "main.py").write_text("print('safe')", encoding="utf-8")
            with (
                patch("services.groq_analyzer.httpx.AsyncClient", fake_client),
                patch("services.groq_analyzer.get_secret", return_value="groq-test"),
                patch("services.groq_analyzer.get_relevant_cve_context", return_value="[]"),
                patch("services.groq_analyzer.get_windows_docs_summary", return_value=""),
            ):
                report = await groq_analyzer.analyze_repository(Path(temp_dir), [])

        self.assertEqual(report["veredicto"], "LIMPIO")
        self.assertEqual(len(fake_client.requests), 1)
        url, headers, payload = fake_client.requests[0]
        self.assertEqual(url, groq_analyzer.GROQ_CHAT_URL)
        self.assertEqual(headers["Authorization"], "Bearer groq-test")
        self.assertEqual(payload["model"], groq_analyzer.GROQ_MODEL)
        self.assertEqual(payload["max_completion_tokens"], 1536)

    def test_credit_balance_error_is_explained(self):
        message = groq_analyzer.describe_groq_error(
            429,
            "credit_balance_exhausted",
            "You have no credits remaining.",
        )

        self.assertIn("cuota gratuita", message)
        self.assertIn("no credits remaining", message)


if __name__ == "__main__":
    unittest.main()
