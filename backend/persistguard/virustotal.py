"""Bounded read-only VirusTotal metadata client and tenant-bound secret storage."""
import hashlib
import hmac
import json
import os
import re
import time
from pathlib import Path
from uuid import UUID

import httpx
from cryptography.fernet import Fernet, InvalidToken

EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
STATS = ("malicious", "suspicious", "harmless", "undetected", "timeout", "confirmed-timeout", "failure", "type-unsupported")


class ProviderError(Exception):
    def __init__(self, status: str, message: str, http_status: int = 503, retry_after: int = 0):
        super().__init__(message)
        self.status, self.http_status, self.retry_after = status, http_status, retry_after


def master_key() -> bytes:
    try:
        path = os.environ.get("PERSISTGUARD_INTEGRATION_KEY_FILE", "")
        if not path:
            raise ValueError()
        with Path(path).open("rb") as source:
            value = source.read(1025).strip()
        Fernet(value)
        return value
    except (OSError, ValueError, TypeError):
        raise ProviderError("secret_storage_unavailable", "Integration secret storage is unavailable. Configure the backend master key file.") from None


def secret_storage_ready() -> bool:
    try:
        master_key()
        return True
    except ProviderError:
        return False


def encrypt_key(organization_id: UUID, api_key: str) -> tuple[bytes, str]:
    if not 16 <= len(api_key) <= 256 or any(not 33 <= ord(char) <= 126 for char in api_key):
        raise ProviderError("invalid_key", "Enter a valid VirusTotal API key without whitespace.", 422)
    key = master_key()
    payload = json.dumps({"organization_id": str(organization_id), "api_key": api_key}).encode()
    fingerprint = hmac.new(key, b"virustotal:" + api_key.encode(), hashlib.sha256).hexdigest()
    return Fernet(key).encrypt(payload), fingerprint


def decrypt_key(organization_id: UUID, ciphertext: bytes) -> str:
    try:
        payload = json.loads(Fernet(master_key()).decrypt(ciphertext))
        if payload["organization_id"] != str(organization_id) or not isinstance(payload["api_key"], str):
            raise ValueError()
        return payload["api_key"]
    except (InvalidToken, ValueError, KeyError, TypeError):
        raise ProviderError("secret_storage_unavailable", "The connector key could not be read. Ask an administrator to configure it again.") from None


def sanitize_report(document: object, sha256: str) -> dict:
    try:
        data = document["data"]
        attributes = data["attributes"]
        if data["type"] != "file" or data["id"] != sha256 or attributes.get("sha256", sha256) != sha256:
            raise ValueError()
        stats = attributes["last_analysis_stats"]
        if not isinstance(stats, dict) or not all(name in stats for name in STATS[:4]):
            raise ValueError()
        counters = {name: stats[name] for name in STATS if name in stats}
        if any(type(value) is not int or not 0 <= value <= 100000 for value in counters.values()):
            raise ValueError()
        analysis = attributes.get("last_analysis_date")
        reputation = attributes.get("reputation")
        if analysis is not None and (type(analysis) is not int or not 0 <= analysis <= 4102444800):
            raise ValueError()
        if reputation is not None and (type(reputation) is not int or not -1000000000 <= reputation <= 1000000000):
            raise ValueError()
        return {"stats": counters, "last_analysis_date": analysis, "reputation": reputation}
    except (KeyError, TypeError, ValueError, AttributeError):
        raise ProviderError("invalid_response", "VirusTotal returned an invalid file report.", 502) from None


def fetch_report(api_key: str, sha256: str) -> dict | None:
    # The only outbound URL is a fixed HTTPS metadata endpoint. Ignore provider
    # URLs in responses. No upload, rescan, download, redirect, or proxy support.
    if not re.fullmatch(r"[0-9a-f]{64}", sha256):
        raise ProviderError("invalid_hash", "A SHA-256 hash is required.", 422)
    try:
        deadline = time.monotonic() + 10
        with httpx.Client(timeout=httpx.Timeout(5, connect=3), follow_redirects=False, trust_env=False) as client:
            with client.stream("GET", f"https://www.virustotal.com/api/v3/files/{sha256}",
                               headers={"x-apikey": api_key, "Accept": "application/json"}) as response:
                if response.status_code in (401, 403):
                    raise ProviderError("authentication_failed", "VirusTotal rejected this API key or its permissions.", 502)
                if response.status_code == 429:
                    retry = response.headers.get("Retry-After", "60")
                    delay = max(60, min(int(retry), 3600)) if retry.isdigit() and len(retry) <= 6 else 60
                    raise ProviderError("quota_exceeded", "VirusTotal quota is exhausted. Retry after the cooldown.", 429, delay)
                if response.status_code == 404:
                    return None
                if response.status_code != 200:
                    raise ProviderError("provider_unavailable", "VirusTotal is unavailable. Retry later.")
                payload = bytearray()
                for chunk in response.iter_bytes():
                    if time.monotonic() > deadline:
                        raise ProviderError("timeout", "VirusTotal lookup timed out.")
                    payload.extend(chunk)
                    if len(payload) > 2 * 1024 * 1024:
                        raise ProviderError("invalid_response", "VirusTotal returned an oversized response.", 502)
                return sanitize_report(json.loads(payload), sha256)
    except ProviderError:
        raise
    except httpx.TimeoutException:
        raise ProviderError("timeout", "VirusTotal lookup timed out.") from None
    except (httpx.HTTPError, OSError, ValueError, UnicodeError):
        raise ProviderError("provider_unavailable", "VirusTotal did not return a valid response.") from None
