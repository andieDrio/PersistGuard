"""Agent gateway endpoints authenticated by a trusted mTLS-terminating reverse proxy."""

import ipaddress
import json
import os
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from hmac import compare_digest
from typing import Annotated
from urllib.parse import unquote
from uuid import UUID

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509.oid import NameOID
from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from persistguard.auth import database_session
from persistguard.models import AgentCredential, Endpoint, Organization, ScanJob
from persistguard.rotation import record_rotation, renew_certificate

router = APIRouter(tags=["Agent Gateway"], include_in_schema=False)
MAX_AGENT_RESULT_BYTES = 10 * 1024 * 1024


@dataclass(frozen=True)
class AgentPrincipal:
    endpoint: Endpoint
    organization: Organization
    credential: AgentCredential


def proxy_certificate_identity(
    verification: str | None,
    serial: str | None,
    escaped_certificate: str | None,
    supplied_secret: str | None,
    configured_secret: str,
) -> tuple[str, str]:
    serial = serial.lower() if isinstance(serial, str) else serial
    if (
        verification != "SUCCESS"
        or not isinstance(serial, str)
        or not re.fullmatch(r"[1-9a-f][0-9a-f]{0,39}", serial)
        or not isinstance(escaped_certificate, str)
        or not escaped_certificate
        or not re.fullmatch(r"[0-9a-f]{64}", configured_secret)
        or not isinstance(supplied_secret, str)
        or not compare_digest(supplied_secret, configured_secret)
    ):
        raise HTTPException(status_code=401, detail="Verified agent certificate required")
    try:
        certificate_pem = unquote(escaped_certificate)
        certificate = x509.load_pem_x509_certificate(certificate_pem.encode("ascii"))
    except (ValueError, UnicodeEncodeError):
        raise HTTPException(status_code=401, detail="Verified agent certificate required") from None
    if format(certificate.serial_number, "x") != serial:
        raise HTTPException(status_code=401, detail="Verified agent certificate required")
    fingerprint = certificate.fingerprint(hashes.SHA256()).hex()
    return serial.lower(), fingerprint


def _resolve_agent_principal(
    verification: str | None,
    serial_header: str | None,
    escaped_certificate: str | None,
    proxy_secret: str | None,
    session: Session,
    *,
    allow_superseded: bool = False,
) -> AgentPrincipal:
    serial, fingerprint = proxy_certificate_identity(
        verification, serial_header, escaped_certificate, proxy_secret,
        os.getenv("PERSISTGUARD_AGENT_PROXY_SECRET", ""),
    )
    now = datetime.now(UTC)
    credential = session.get(AgentCredential, serial)
    denied = HTTPException(status_code=403, detail="Agent credential unavailable")
    if (
        credential is None
        or credential.revoked_at is not None
        or (credential.superseded_at is not None and not allow_superseded)
        or credential.expires_at <= now
    ):
        raise denied

    endpoint = session.get(Endpoint, credential.endpoint_id)
    if endpoint is None or endpoint.status != "approved" or endpoint.device_public_key is None:
        raise denied
    organization = session.get(Organization, endpoint.organization_id)
    if (
        organization is None
        or organization.status != "active"
        or (organization.expires_at is not None and organization.expires_at < now.date())
    ):
        raise denied

    try:
        certificate = x509.load_pem_x509_certificate(credential.certificate_pem.encode("ascii"))
        if not compare_digest(certificate.fingerprint(hashes.SHA256()).hex(), fingerprint):
            raise denied
        subject = certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        san = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        identity = f"urn:persistguard:endpoint:{endpoint.id}"
        certificate_public_key = certificate.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    except (ValueError, UnicodeEncodeError, x509.ExtensionNotFound):
        raise denied from None

    if (
        not subject
        or subject[0].value != str(endpoint.id)
        or identity not in san.get_values_for_type(x509.UniformResourceIdentifier)
        or format(certificate.serial_number, "x") != serial
        or not certificate.not_valid_before_utc <= now < certificate.not_valid_after_utc
        or not compare_digest(certificate_public_key, endpoint.device_public_key)
    ):
        raise denied

    if allow_superseded and credential.superseded_at is not None:
        successor = session.scalar(select(AgentCredential).where(
            AgentCredential.endpoint_id == endpoint.id,
            AgentCredential.replaces_serial == serial,
        ))
        if successor is None or successor.revoked_at is not None or successor.superseded_at is not None or successor.expires_at <= now:
            raise denied
    return AgentPrincipal(endpoint, organization, credential)


def require_agent_principal(
    verification: Annotated[str | None, Header(alias="X-PersistGuard-Client-Cert-Verify")] = None,
    serial: Annotated[str | None, Header(alias="X-PersistGuard-Client-Cert-Serial")] = None,
    escaped_certificate: Annotated[str | None, Header(alias="X-PersistGuard-Client-Cert")] = None,
    proxy_secret: Annotated[str | None, Header(alias="X-PersistGuard-Proxy-Auth")] = None,
    session: Session = Depends(database_session),  # noqa: B008
) -> AgentPrincipal:
    return _resolve_agent_principal(verification, serial, escaped_certificate, proxy_secret, session)


def require_renewal_principal(
    verification: Annotated[str | None, Header(alias="X-PersistGuard-Client-Cert-Verify")] = None,
    serial: Annotated[str | None, Header(alias="X-PersistGuard-Client-Cert-Serial")] = None,
    escaped_certificate: Annotated[str | None, Header(alias="X-PersistGuard-Client-Cert")] = None,
    proxy_secret: Annotated[str | None, Header(alias="X-PersistGuard-Proxy-Auth")] = None,
    session: Session = Depends(database_session),  # noqa: B008
) -> AgentPrincipal:
    return _resolve_agent_principal(
        verification, serial, escaped_certificate, proxy_secret, session, allow_superseded=True,
    )


@router.get("/api/agent/identity")
def agent_identity(
    principal: Annotated[AgentPrincipal, Depends(require_agent_principal)],
    response: Response,
) -> dict:
    response.headers["Cache-Control"] = "no-store"
    return {
        "endpoint_id": str(principal.endpoint.id),
        "organization_id": str(principal.organization.id),
        "last_seen": principal.endpoint.last_seen,
    }


@router.post("/api/agent/heartbeat")
async def agent_heartbeat(
    principal: Annotated[AgentPrincipal, Depends(require_agent_principal)],
    session: Annotated[Session, Depends(database_session)],
    request: Request,
    response: Response,
) -> dict:
    now = datetime.now(UTC)
    body = await request.body()
    if body:
        if len(body) > 16 * 1024:
            raise HTTPException(status_code=413, detail="Heartbeat payload exceeds the permitted size")
        try:
            payload = json.loads(body)
        except (ValueError, UnicodeDecodeError):
            raise HTTPException(status_code=422, detail="Heartbeat payload must be valid JSON") from None
        if not isinstance(payload, dict):
            raise HTTPException(status_code=422, detail="Heartbeat payload must be an object")
        network = payload.get("network")
        if network is not None:
            if not isinstance(network, dict):
                raise HTTPException(status_code=422, detail="Network identity must be an object")
            ip_values = network.get("ip_addresses", [])
            mac_values = network.get("mac_addresses", [])
            if not isinstance(ip_values, list) or len(ip_values) > 32 or not isinstance(mac_values, list) or len(mac_values) > 32:
                raise HTTPException(status_code=422, detail="Network identity contains too many addresses")
            if any(not isinstance(value, str) for value in ip_values):
                raise HTTPException(status_code=422, detail="Network identity contains an invalid IP address")
            try:
                ip_addresses = sorted({str(ipaddress.ip_address(value)) for value in ip_values})
            except ValueError:
                raise HTTPException(status_code=422, detail="Network identity contains an invalid IP address") from None
            if any(
                not isinstance(value, str) or not re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", value)
                for value in mac_values
            ):
                raise HTTPException(status_code=422, detail="Network identity contains an invalid MAC address")
            principal.endpoint.ip_addresses = ip_addresses
            principal.endpoint.mac_addresses = sorted({value.lower() for value in mac_values})
            principal.endpoint.network_reported_at = now
    principal.endpoint.last_seen = now
    session.commit()
    response.headers["Cache-Control"] = "no-store"
    return {
        "endpoint_id": str(principal.endpoint.id),
        "organization_id": str(principal.organization.id),
        "last_seen": now,
    }


@router.post("/api/agent/scan-jobs/poll")
def poll_agent_job(
    principal: Annotated[AgentPrincipal, Depends(require_agent_principal)],
    session: Annotated[Session, Depends(database_session)],
    response: Response,
):
    job = session.scalar(
        select(ScanJob)
        .where(
            ScanJob.endpoint_id == principal.endpoint.id,
            ScanJob.organization_id == principal.organization.id,
            ScanJob.status == "queued",
        )
        .order_by(ScanJob.created_at, ScanJob.id)
        .with_for_update(skip_locked=True)
        .limit(1)
    )
    response.headers["Cache-Control"] = "no-store"
    if job is None:
        return Response(status_code=204, headers={"Cache-Control": "no-store"})
    job.status = "dispatched"
    session.commit()
    return {"id": str(job.id), "scan_type": job.scan_type, "status": job.status}


@router.put("/api/agent/scan-jobs/{job_id}/result")
async def submit_agent_result(
    job_id: UUID,
    request: Request,
    principal: Annotated[AgentPrincipal, Depends(require_agent_principal)],
    session: Annotated[Session, Depends(database_session)],
    response: Response,
) -> dict:
    content_length = request.headers.get("content-length")
    if content_length and (not content_length.isdigit() or int(content_length) > MAX_AGENT_RESULT_BYTES):
        raise HTTPException(status_code=413, detail="Agent result exceeds the permitted size")
    raw = await request.body()
    if len(raw) > MAX_AGENT_RESULT_BYTES:
        raise HTTPException(status_code=413, detail="Agent result exceeds the permitted size")
    try:
        report = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        raise HTTPException(status_code=422, detail="Agent result must be valid JSON") from None
    if not isinstance(report, dict) or not isinstance(report.get("collectors"), dict):
        raise HTTPException(status_code=422, detail="Agent result is missing collector data")

    job = session.scalar(
        select(ScanJob).where(
            ScanJob.id == job_id,
            ScanJob.endpoint_id == principal.endpoint.id,
            ScanJob.organization_id == principal.organization.id,
        ).with_for_update()
    )
    if job is None:
        raise HTTPException(status_code=404, detail="Scan job not found")
    now = datetime.now(UTC)
    if job.status in ("completed", "partial", "failed", "canceled"):
        if job.result == report:
            finished_at = job.finished_at or now
            return {"id": str(job.id), "status": job.status, "finished_at": finished_at}
        raise HTTPException(status_code=409, detail="Scan job already has a different terminal result")
    if job.status != "dispatched":
        raise HTTPException(status_code=409, detail="Scan job was not dispatched to this endpoint")

    statuses = [item.get("status") for item in report["collectors"].values() if isinstance(item, dict)]
    job.result = report
    job.finished_at = now
    if statuses and all(value == "collected" for value in statuses):
        job.status = "completed"
    elif statuses and all(value == "error" for value in statuses):
        job.status = "failed"
    else:
        job.status = "partial"
    session.commit()
    response.headers["Cache-Control"] = "no-store"
    return {"id": str(job.id), "status": job.status, "finished_at": now}


@router.post("/api/agent/certificate/renew")
def renew_agent_certificate(
    principal: Annotated[AgentPrincipal, Depends(require_renewal_principal)],
    session: Annotated[Session, Depends(database_session)],
    response: Response,
) -> dict:
    now = datetime.now(UTC)
    replacement = renew_certificate(session, principal.endpoint, principal.credential, now)
    session.commit()
    response.headers["Cache-Control"] = "no-store"
    return {
        "certificate_pem": replacement.certificate_pem,
        "expires_at": replacement.expires_at,
    }


@router.post("/api/agent/certificate/confirm")
def confirm_agent_certificate(
    principal: Annotated[AgentPrincipal, Depends(require_agent_principal)],
    session: Annotated[Session, Depends(database_session)],
    response: Response,
) -> dict:
    current = principal.credential
    if not current.replaces_serial or current.superseded_at is not None:
        raise HTTPException(status_code=409, detail="Replacement certificate confirmation is not valid")
    previous = session.get(AgentCredential, current.replaces_serial)
    if previous is None or previous.endpoint_id != principal.endpoint.id:
        raise HTTPException(status_code=403, detail="Previous device credential unavailable")
    if previous.revoked_at is None:
        previous.revoked_at = datetime.now(UTC)
        record_rotation(session, principal.endpoint, "agent_credentials.confirm")
    session.commit()
    response.headers["Cache-Control"] = "no-store"
    return {"confirmed": True}
