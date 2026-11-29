"""Bounded, single-flight readiness with server-authorized operator diagnostics."""
import asyncio
from dataclasses import dataclass
import os
import re
import secrets
import time
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from sqlalchemy import text

from persistguard.auth import AuthenticatedUser, local_identity
from persistguard.browser_sessions import BrowserSessions, allowed_origin
from persistguard.database import DatabaseDeadlines, bounded_integer, identity_engine

router = APIRouter(tags=["Operations"])
SCHEMA_REVISION = "0024_alert_suppression"


@dataclass
class WorkerHealth:
    task: asyncio.Task | None = None
    successful: bool = False
    completed_at: float = 0

    def completed(self, successful):
        self.successful = successful
        self.completed_at = time.monotonic()

    def status(self, stale_seconds):
        if self.task is None or self.task.done():
            return "stopped"
        if not self.completed_at:
            return "starting"
        if not self.successful:
            return "degraded"
        return "ready" if time.monotonic() - self.completed_at <= stale_seconds else "stale"


def worker_health(app, name):
    runtime = getattr(getattr(app, "state", None), "readiness", None)
    if runtime is None:
        return None
    return runtime.workers.setdefault(name, WorkerHealth())


def check_dependencies():
    # Fixed status vocabulary only. Exception messages/URLs/paths never leave
    # this boundary. External-provider settings are deliberately not consulted.
    result = {"database": "unavailable", "authentication": "unavailable"}
    try:
        url = os.getenv("PERSISTGUARD_DATABASE_URL")
        if url:
            with identity_engine(url).connect() as connection:
                revision = connection.scalar(text("SELECT version_num FROM alembic_version"))
                result["database"] = "ready" if revision == SCHEMA_REVISION else "schema_mismatch"
    except Exception:
        pass
    try:
        origins = os.getenv("PERSISTGUARD_DASHBOARD_ORIGINS", "").split(",")
        if not allowed_origin(origins[0].strip().rstrip("/")):
            raise ValueError("Missing origin")
        store = BrowserSessions.configured()
        # Test encryption and atomic read/write in both required directories
        # without inspecting or modifying real credentials/session records.
        for name in ("credentials", "sessions"):
            path = store.directory / name / (".readiness-" + secrets.token_hex(12) + ".probe")
            try:
                store.write(path, {"probe": True})
                if store.read(path) != {"probe": True}:
                    raise ValueError("Probe failed")
            finally:
                path.unlink(missing_ok=True)
        result["authentication"] = "ready"
    except Exception:
        pass
    return result


class Readiness:
    def __init__(self):
        self.deadlines = DatabaseDeadlines.configured()
        self.timeout = bounded_integer("PERSISTGUARD_READY_MS", 5000, 100, 5000) / 1000
        self.stale_seconds = bounded_integer("PERSISTGUARD_WORKER_STALE_SECONDS", 600, 30, 3600)
        self.workers: dict[str, WorkerHealth] = {}
        self.draining = False
        self.probe = None

    async def snapshot(self):
        if self.draining:
            return {"lifecycle": "draining"}
        if self.probe is None or self.probe.done():
            self.probe = asyncio.create_task(asyncio.to_thread(check_dependencies))
        try:
            # Cancellation/timeout only ends this waiter. One retained probe
            # owns its thread until completion, including under repeated polls.
            result = dict(await asyncio.wait_for(asyncio.shield(self.probe), self.timeout))
        except TimeoutError:
            result = {"dependencies": "timeout"}
        except Exception:
            result = {"dependencies": "unavailable"}
        if self.draining:
            return {"lifecycle": "draining"}
        for name in ("alerts", "scheduler"):
            worker = self.workers.get(name)
            result[name] = worker.status(self.stale_seconds) if worker else "stopped"
        return result

    async def close(self):
        self.draining = True
        if self.probe is not None:
            try:
                await asyncio.shield(self.probe)
            except Exception:
                pass


def build_identity():
    revision = os.getenv("PERSISTGUARD_BUILD_REVISION", "")
    version = os.getenv("PERSISTGUARD_BUILD_VERSION", "")
    return {
        "revision": revision.lower() if re.fullmatch(r"[a-fA-F0-9]{40}", revision) else "unknown",
        "version": version if re.fullmatch(r"[A-Za-z0-9._+-]{1,64}", version) else "unversioned",
        "schema": SCHEMA_REVISION,
    }


async def readiness_response(request, diagnostics=False):
    runtime = getattr(request.app.state, "readiness", None)
    checks = await runtime.snapshot() if runtime else {"lifecycle": "starting"}
    ready = bool(checks) and all(value == "ready" for value in checks.values())
    data = {"status": "ready" if ready else "not_ready"}
    if diagnostics:
        data.update(checks=checks, build=build_identity())
    return JSONResponse(data, status_code=200 if ready else 503,
                        headers={"Cache-Control": "no-store", **({} if ready else {"Retry-After": "5"})})


@router.get("/readyz")
async def ready(request: Request):
    return await readiness_response(request)


@router.get("/api/operations/readiness")
async def operations_readiness(request: Request, user: Annotated[AuthenticatedUser, Depends(local_identity)]):
    if user.role != "admin" or not user.platform_admin:
        raise HTTPException(403, "Operator diagnostics require Super Admin access")
    return await readiness_response(request, diagnostics=True)
