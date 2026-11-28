"""Compatibility gates; run with requirements-dev.txt."""
import os
import subprocess
import sys
import unittest
from unittest.mock import patch

import httpx
import httpx2
from fastapi.testclient import TestClient
from sqlalchemy import text

from persistguard import virustotal
from persistguard.api import app
from persistguard.database import database_lifecycle


class DependencyCompatibilityTests(unittest.TestCase):
    def fresh_process(self, code):
        result = subprocess.run(
            [sys.executable, "-c", code], capture_output=True, text=True,
            timeout=60, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("StarletteDeprecationWarning", result.stderr)
        self.assertNotIn(": ResourceWarning:", result.stderr)

    def test_dep01_warning_free_import(self):
        self.fresh_process(
            "import warnings; warnings.simplefilter('error'); "
            "from fastapi.testclient import TestClient"
        )

    def test_dep02_api_response(self):
        with TestClient(app) as client:
            self.assertIsInstance(client, httpx2.Client)
            response = client.get("/healthz")
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json(), {"status": "ok"})

    def test_dep03_unauthenticated_boundary(self):
        with TestClient(app) as client:
            response = client.get("/api/attack-coverage")
            self.assertEqual(response.status_code, 401)
            self.assertEqual(response.headers["www-authenticate"], "Bearer")

    def test_dep04_lifespan_cleanup(self):
        # SQLite exercises actual engine disposal without touching live data.
        # TestClient shuts down on its portal thread; allow sequential cross-thread
        # connection closure after the test thread has returned the connection.
        with patch.dict(os.environ, {"PERSISTGUARD_DATABASE_URL": ""}):
            with TestClient(app) as client:
                engine = database_lifecycle.engine("sqlite://?check_same_thread=false")
                with engine.connect() as connection:
                    connection.execute(text("SELECT 1"))
                    raw = connection.connection.driver_connection
                self.assertEqual(client.get("/healthz").status_code, 200)
            import sqlite3
            with self.assertRaises(sqlite3.ProgrammingError):
                raw.execute("SELECT 1")

    def test_dep05_production_httpx(self):
        original = httpx.Client
        def handler(request):
            self.assertEqual(request.url.host, "www.virustotal.com")
            self.assertEqual(request.method, "GET")
            return httpx.Response(404)
        def client(**kwargs):
            self.assertFalse(kwargs["follow_redirects"])
            self.assertFalse(kwargs["trust_env"])
            return original(**kwargs, transport=httpx.MockTransport(handler))
        self.assertIs(virustotal.httpx, httpx)
        with patch.object(virustotal.httpx, "Client", client):
            self.assertIsNone(virustotal.fetch_report("test-only", "a" * 64))

    def test_dep06_transport_errors(self):
        for error, status in (
            (httpx.ReadTimeout("test-only"), "timeout"),
            (httpx.ConnectError("test-only"), "provider_unavailable"),
        ):
            with self.subTest(status=status):
                with patch.object(virustotal.httpx, "Client", side_effect=error):
                    with self.assertRaises(virustotal.ProviderError) as caught:
                        virustotal.fetch_report("test-only", "a" * 64)
                self.assertEqual(caught.exception.status, status)
                self.assertNotIn("test-only", str(caught.exception))

    def test_dep07_independent_clients(self):
        self.assertIsNot(httpx, httpx2)
        self.assertIsNot(httpx.Client, httpx2.Client)
        with httpx.Client(transport=httpx.MockTransport(
            lambda request: httpx.Response(200, json={"ok": True})
        )) as outbound:
            with TestClient(app) as inbound:
                self.assertIsInstance(inbound, httpx2.Client)
                self.assertEqual(inbound.get("/healthz").status_code, 200)
                self.assertEqual(outbound.get("https://example.invalid").json(), {"ok": True})

    def test_dep08_fresh_process(self):
        self.fresh_process(
            "import warnings; warnings.simplefilter('always'); "
            "import httpx, httpx2; from fastapi import FastAPI; "
            "from fastapi.testclient import TestClient; "
            "from persistguard import virustotal; "
            "assert virustotal.httpx is httpx; "
            "app=FastAPI(); "
            "client=TestClient(app); "
            "assert isinstance(client,httpx2.Client); "
            "assert client.get('/openapi.json').status_code==200; client.close()"
        )
