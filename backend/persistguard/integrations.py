"""Tenant-scoped VirusTotal configuration and explicit collected-hash enrichment."""
from datetime import timedelta
from math import ceil
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute
from pydantic import BaseModel, ConfigDict, Field, SecretStr
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from persistguard import virustotal as provider
from persistguard.audit import commit_audit_event
from persistguard.auth import AuthenticatedUser, database_session, linked_account, local_identity
from persistguard.models import ScanJob, VirusTotalCache, VirusTotalIntegration, VirusTotalQuota
from persistguard.normalize_inventory import Source, normalize_inventory
from persistguard.scan_queue import TARGETED_SCAN_SOURCES

class PrivateIntegrationRoute(APIRoute):
    validation_message = "Check the integration fields, revision, and collected SHA-256 reference."
    def get_route_handler(self):
        handler = super().get_route_handler()
        async def private_handler(request):
            try:
                response = await handler(request)
            except RequestValidationError:
                # Default validation errors can include the entire raw body,
                # including a key when a different required field is missing.
                return JSONResponse({"detail": self.validation_message},
                                    status_code=422, headers={"Cache-Control": "no-store"})
            except HTTPException as error:
                error.headers = {**(error.headers or {}), "Cache-Control": "no-store"}
                raise
            response.headers["Cache-Control"] = "no-store"
            return response
        return private_handler


router = APIRouter(tags=["Integrations"], route_class=PrivateIntegrationRoute)
DB = Annotated[Session, Depends(database_session)]
Reader = Annotated[AuthenticatedUser, Depends(local_identity)]
Actor = Annotated[AuthenticatedUser, Depends(linked_account)]


class Revision(BaseModel):
    model_config = ConfigDict(extra="forbid")
    revision: int = Field(ge=0)


class Configuration(Revision):
    enabled: bool
    api_key: SecretStr | None = None


class HashReference(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source: Source
    artifact_index: int = Field(ge=0)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


def authorize(session, actor, action, admin=False):
    if not actor.organization_active or actor.role not in (("admin",) if admin else ("admin", "analyst")):
        commit_audit_event(session, actor, action, 403)
        raise HTTPException(403, "Access denied")


def now(session):
    return session.scalar(select(func.clock_timestamp()))


def config_row(session, org, lock=False):
    statement = select(VirusTotalIntegration).where(VirusTotalIntegration.organization_id == org)
    return session.scalar(statement.with_for_update() if lock else statement)


def configuration(row, actor):
    return {"configured": bool(row and row.encrypted_key), "enabled": bool(row and row.enabled),
            "revision": row.revision if row else 0, "last_test_at": row.last_test_at if row else None,
            "last_test_status": row.last_test_status if row else None,
            "can_manage": actor.role == "admin", "can_lookup": actor.role in ("admin", "analyst"),
            "secret_storage_ready": provider.secret_storage_ready()}


def fail(error):
    raise HTTPException(error.http_status, str(error),
                        headers={"Retry-After": str(error.retry_after)} if error.retry_after else None)


def version(row, revision):
    if row is None or row.revision != revision:
        raise HTTPException(409, "Integration settings changed. Refresh before trying again.")


@router.get("/api/integrations/virustotal")
def get_configuration(user: Reader, session: DB, response: Response):
    response.headers["Cache-Control"] = "no-store"
    return configuration(config_row(session, user.organization_id), user)


@router.put("/api/integrations/virustotal")
def save_configuration(data: Configuration, user: Actor, session: DB):
    authorize(session, user, "virustotal.configure", admin=True)
    encrypted = None
    if data.api_key is not None:
        try:
            encrypted = provider.encrypt_key(user.organization_id, data.api_key.get_secret_value())
        except provider.ProviderError as error:
            fail(error)
    session.execute(insert(VirusTotalIntegration).values(organization_id=user.organization_id)
                    .on_conflict_do_nothing())
    row = config_row(session, user.organization_id, True)
    version(row, data.revision)
    if encrypted:
        row.encrypted_key, row.credential_hash = encrypted
    if data.enabled and row.encrypted_key is None:
        raise HTTPException(422, "Save a VirusTotal API key before enabling lookups.")
    row.enabled, row.revision = data.enabled, row.revision + 1
    row.last_test_at = row.last_test_status = None
    commit_audit_event(session, user, "virustotal.configure", 200)
    return configuration(row, user)


@router.delete("/api/integrations/virustotal")
def remove_configuration(data: Revision, user: Actor, session: DB):
    authorize(session, user, "virustotal.remove", admin=True)
    row = config_row(session, user.organization_id, True)
    version(row, data.revision)
    row.encrypted_key = row.credential_hash = None
    row.enabled, row.revision = False, row.revision + 1
    row.last_test_at = row.last_test_status = None
    commit_audit_event(session, user, "virustotal.remove", 200)
    return configuration(row, user)


def eligible_hash(session, user, job_id, reference):
    job = session.scalar(select(ScanJob).where(ScanJob.id == job_id, ScanJob.organization_id == user.organization_id))
    unavailable = HTTPException(404, "Collected executable hash not found in this scan artifact.")
    if job is None or not isinstance(job.result, dict):
        raise unavailable
    target = TARGETED_SCAN_SOURCES.get(job.scan_type)
    if target and target != reference.source:
        raise unavailable
    try:
        collector = job.result["collectors"][reference.source]
        if collector["status"] not in ("collected", "partial"):
            raise ValueError()
        inventory = normalize_inventory(reference.source, collector["report"])
        artifact = inventory.artifacts[reference.artifact_index]
    except (ValueError, KeyError, TypeError, IndexError):
        raise unavailable from None
    if reference.sha256 not in {command.executable_sha256 for command in artifact.commands}:
        raise unavailable


def cached_result(session, user, reference):
    cache = session.get(VirusTotalCache, (user.organization_id, reference.sha256))
    row = config_row(session, user.organization_id)
    return {"sha256": reference.sha256, "status": cache.status if cache else "not_cached",
            "report": cache.report if cache else None, "checked_at": cache.checked_at if cache else None,
            "expires_at": cache.expires_at if cache else None,
            "stale": bool(cache and cache.expires_at <= now(session)),
            "enabled": bool(row and row.enabled), "can_lookup": user.role in ("admin", "analyst")}


def reserve(session, user, action, expected_revision=None):
    row = config_row(session, user.organization_id, True)
    if expected_revision is not None:
        version(row, expected_revision)
    if row is None or not row.enabled or row.encrypted_key is None:
        raise HTTPException(409, "Ask an administrator to enable the VirusTotal integration.")
    try:
        api_key = provider.decrypt_key(user.organization_id, row.encrypted_key)
    except provider.ProviderError as error:
        fail(error)
    timestamp = now(session)
    digest, revision = row.credential_hash, row.revision
    session.execute(insert(VirusTotalQuota).values(credential_hash=digest, next_request_at=timestamp)
                    .on_conflict_do_nothing())
    bucket = session.scalar(select(VirusTotalQuota).where(VirusTotalQuota.credential_hash == digest).with_for_update())
    timestamp = now(session)
    if bucket.next_request_at > timestamp:
        wait = ceil((bucket.next_request_at - timestamp).total_seconds())
        commit_audit_event(session, user, action, 429)
        raise HTTPException(429, f"VirusTotal request cooldown. Retry in {wait} seconds.", headers={"Retry-After": str(wait)})
    bucket.next_request_at = timestamp + timedelta(seconds=16)
    commit_audit_event(session, user, action + ".requested", 202)
    # Reservation and audit are durable before external I/O; no DB locks held.
    return api_key, digest, revision


def request_report(session, user, sha256, action, expected_revision=None):
    if expected_revision is not None:
        version(config_row(session, user.organization_id), expected_revision)
    api_key, digest, revision = reserve(session, user, action, expected_revision)
    error = None
    try:
        report = provider.fetch_report(api_key, sha256)
    except provider.ProviderError as cause:
        report, error = None, cause
    session.expire_all()
    row = config_row(session, user.organization_id, True)
    if error and error.retry_after:
        bucket = session.scalar(select(VirusTotalQuota).where(VirusTotalQuota.credential_hash == digest).with_for_update())
        bucket.next_request_at = max(bucket.next_request_at, now(session) + timedelta(seconds=error.retry_after))
    if row is None or row.revision != revision:
        commit_audit_event(session, user, action, 409)
        raise HTTPException(409, "Integration settings changed. Refresh before trying again.")
    if action == "virustotal.test":
        row.last_test_at, row.last_test_status = now(session), error.status if error else "connected"
    if error:
        commit_audit_event(session, user, action, error.http_status)
        fail(error)
    return report


@router.post("/api/integrations/virustotal/test")
def test_configuration(data: Revision, user: Actor, session: DB):
    authorize(session, user, "virustotal.test", admin=True)
    request_report(session, user, provider.EMPTY_SHA256, "virustotal.test", data.revision)
    commit_audit_event(session, user, "virustotal.test", 200)
    return configuration(config_row(session, user.organization_id), user)


@router.get("/api/scan-jobs/{job_id}/virustotal")
def get_cached(job_id: UUID, reference: Annotated[HashReference, Depends()], user: Reader, session: DB, response: Response):
    response.headers["Cache-Control"] = "no-store"
    eligible_hash(session, user, job_id, reference)
    return cached_result(session, user, reference)


@router.post("/api/scan-jobs/{job_id}/virustotal")
def lookup_hash(job_id: UUID, reference: HashReference, user: Actor, session: DB):
    authorize(session, user, "virustotal.lookup")
    eligible_hash(session, user, job_id, reference)
    cached = cached_result(session, user, reference)
    if cached["status"] != "not_cached" and not cached["stale"]:
        return cached
    report = request_report(session, user, reference.sha256, "virustotal.lookup")
    timestamp = now(session)
    values = dict(organization_id=user.organization_id, sha256=reference.sha256,
                  status="found" if report is not None else "not_found", report=report,
                  checked_at=timestamp, expires_at=timestamp + timedelta(hours=24 if report is not None else 1))
    session.execute(insert(VirusTotalCache).values(**values).on_conflict_do_update(
        index_elements=["organization_id", "sha256"], set_={key: value for key, value in values.items() if key not in ("organization_id", "sha256")}))
    commit_audit_event(session, user, "virustotal.lookup", 200)
    session.expire_all()
    return cached_result(session, user, reference)
