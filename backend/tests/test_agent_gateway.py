from datetime import UTC, datetime, timedelta
from urllib.parse import quote

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID
from fastapi import HTTPException

from persistguard.agent_gateway import proxy_certificate_identity


def make_certificate():
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "endpoint-test")])
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(0xABCDEF)
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.UniformResourceIdentifier("urn:persistguard:endpoint:test")]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    return format(certificate.serial_number, "x"), quote(certificate.public_bytes(Encoding.PEM).decode("ascii"))


def test_agent_gateway_rejects_missing_or_unverified_client_certificate():
    serial, cert = make_certificate()
    with pytest.raises(HTTPException) as missing:
        proxy_certificate_identity("NONE", serial, cert, "c" * 64, "c" * 64)
    assert missing.value.status_code == 401

    with pytest.raises(HTTPException) as unverified:
        proxy_certificate_identity("FAILED", serial, cert, "c" * 64, "c" * 64)
    assert unverified.value.status_code == 401


def test_agent_gateway_requires_valid_proxy_secret_and_certificate_serial():
    serial, cert = make_certificate()
    with pytest.raises(HTTPException) as denied:
        proxy_certificate_identity("SUCCESS", serial, cert, "wrong", "c" * 64)
    assert denied.value.status_code == 401

    with pytest.raises(HTTPException) as malformed:
        proxy_certificate_identity("SUCCESS", "not-a-serial", cert, "c" * 64, "c" * 64)
    assert malformed.value.status_code == 401


def test_agent_gateway_accepts_only_verified_proxy_metadata():
    serial, cert = make_certificate()
    accepted_serial, fingerprint = proxy_certificate_identity("SUCCESS", serial.upper(), cert, "c" * 64, "c" * 64)
    assert accepted_serial == serial
    assert len(fingerprint) == 64



def make_endpoint_certificate(endpoint_id):
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    key = ec.generate_private_key(ec.SECP256R1())
    public_key = key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, str(endpoint_id))])
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(0xABC123)
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(
            x509.SubjectAlternativeName([
                x509.UniformResourceIdentifier(f"urn:persistguard:endpoint:{endpoint_id}")
            ]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    return certificate, public_key


def test_agent_principal_is_bound_to_certificate_endpoint_and_tenant(monkeypatch):
    from unittest.mock import MagicMock
    from uuid import uuid4

    from cryptography.hazmat.primitives.serialization import Encoding

    from persistguard.agent_gateway import require_agent_principal
    from persistguard.models import AgentCredential, Endpoint, Organization

    organization_id, endpoint_id = uuid4(), uuid4()
    certificate, public_key = make_endpoint_certificate(endpoint_id)
    secret = "d" * 64
    monkeypatch.setenv("PERSISTGUARD_AGENT_PROXY_SECRET", secret)
    organization = Organization(
        id=organization_id, name="Gateway tenant", tenant_code="PG-000123",
        agent_capacity=5, status="active", expires_at=None,
    )
    endpoint = Endpoint(
        id=endpoint_id, organization_id=organization_id, hostname="gateway-test",
        os_family="windows", status="approved", device_public_key=public_key,
    )
    credential = AgentCredential(
        certificate_serial=format(certificate.serial_number, "x"),
        endpoint_id=endpoint_id,
        certificate_pem=certificate.public_bytes(Encoding.PEM).decode("ascii"),
        expires_at=certificate.not_valid_after_utc,
    )
    session = MagicMock()
    session.get.side_effect = lambda model, key: {
        AgentCredential: credential,
        Endpoint: endpoint,
        Organization: organization,
    }.get(model)

    principal = require_agent_principal(
        "SUCCESS",
        credential.certificate_serial,
        quote(credential.certificate_pem),
        secret,
        session,
    )

    assert principal.endpoint.id == endpoint_id
    assert principal.organization.id == organization_id
    assert principal.credential.certificate_serial == credential.certificate_serial


def test_agent_principal_rejects_revoked_credentials(monkeypatch):
    from unittest.mock import MagicMock
    from uuid import uuid4

    from fastapi import HTTPException

    from persistguard.agent_gateway import require_agent_principal
    from persistguard.models import AgentCredential

    secret = "e" * 64
    monkeypatch.setenv("PERSISTGUARD_AGENT_PROXY_SECRET", secret)
    serial, cert = make_certificate()
    revoked = AgentCredential(
        certificate_serial=serial,
        endpoint_id=uuid4(),
        certificate_pem="unused",
        expires_at=datetime.now(UTC) + timedelta(hours=1),
        revoked_at=datetime.now(UTC),
    )
    session = MagicMock()
    session.get.return_value = revoked

    with pytest.raises(HTTPException) as denied:
        require_agent_principal("SUCCESS", serial, cert, secret, session)
    assert denied.value.status_code == 403



def test_agent_poll_dispatches_only_a_queued_job_for_its_endpoint():
    from types import SimpleNamespace
    from unittest.mock import MagicMock
    from uuid import uuid4

    from fastapi import Response

    from persistguard.agent_gateway import poll_agent_job

    job = SimpleNamespace(
        id=uuid4(), endpoint_id=uuid4(), organization_id=uuid4(),
        scan_type="persistence_full_scan", status="queued",
    )
    principal = SimpleNamespace(endpoint=SimpleNamespace(id=job.endpoint_id), organization=SimpleNamespace(id=job.organization_id))
    session = MagicMock()
    session.scalar.return_value = job

    result = poll_agent_job(principal, session, Response())

    assert result == {"id": str(job.id), "scan_type": "persistence_full_scan", "status": "dispatched"}
    assert job.status == "dispatched"
    session.commit.assert_called_once()


def test_agent_result_ingestion_is_tenant_scoped_and_idempotent():
    import asyncio
    from types import SimpleNamespace
    from unittest.mock import MagicMock
    from uuid import uuid4

    from fastapi import Response
    from starlette.requests import Request

    from persistguard.agent_gateway import submit_agent_result

    endpoint_id, organization_id, job_id = uuid4(), uuid4(), uuid4()
    principal = SimpleNamespace(
        endpoint=SimpleNamespace(id=endpoint_id),
        organization=SimpleNamespace(id=organization_id),
    )
    job = SimpleNamespace(
        id=job_id, endpoint_id=endpoint_id, organization_id=organization_id,
        status="dispatched", result=None, finished_at=None,
    )
    report = {"collectors": {"registry": {"status": "collected", "report": {"entries": []}}}}
    body = __import__("json").dumps(report).encode()

    async def receive():
        return {"type": "http.request", "body": body, "more_body": False}

    request = Request({
        "type": "http", "method": "PUT", "path": f"/api/agent/scan-jobs/{job_id}/result",
        "headers": [(b"content-length", str(len(body)).encode())],
    }, receive)
    session = MagicMock()
    session.scalar.return_value = job

    result = asyncio.run(submit_agent_result(job_id, request, principal, session, Response()))

    assert result["id"] == str(job_id)
    assert result["status"] == "completed"
    assert job.result == report
    session.commit.assert_called_once()

    job.status = "completed"
    duplicate_request = Request({
        "type": "http", "method": "PUT", "path": f"/api/agent/scan-jobs/{job_id}/result",
        "headers": [(b"content-length", str(len(body)).encode())],
    }, receive)
    duplicate = asyncio.run(submit_agent_result(job_id, duplicate_request, principal, session, Response()))
    assert duplicate["id"] == str(job_id)
    assert duplicate["status"] == "completed"



def test_agent_certificate_renewal_and_confirmation_retire_previous_credential(monkeypatch):
    from types import SimpleNamespace
    from unittest.mock import MagicMock
    from uuid import uuid4

    from fastapi import Response

    from persistguard import agent_gateway
    from persistguard.agent_gateway import (
        confirm_agent_certificate,
        renew_agent_certificate,
    )
    from persistguard.models import AgentCredential

    endpoint = SimpleNamespace(id=uuid4())
    organization = SimpleNamespace(id=uuid4())
    current = AgentCredential(
        certificate_serial="abcdef12",
        endpoint_id=endpoint.id,
        certificate_pem="replacement-pem",
        expires_at=datetime.now(UTC) + timedelta(days=30),
        replaces_serial="previous1",
    )
    principal = SimpleNamespace(endpoint=endpoint, organization=organization, credential=current)
    replacement = SimpleNamespace(certificate_pem="new-certificate-pem", expires_at=current.expires_at)
    session = MagicMock()
    monkeypatch.setattr(agent_gateway, "renew_certificate", lambda *args: replacement)

    renewed = renew_agent_certificate(principal, session, Response())

    assert renewed["certificate_pem"] == "new-certificate-pem"
    session.commit.assert_called_once()

    previous = AgentCredential(
        certificate_serial="previous1",
        endpoint_id=endpoint.id,
        certificate_pem="old-certificate-pem",
        expires_at=datetime.now(UTC) + timedelta(days=1),
    )
    session.reset_mock()
    session.get.return_value = previous
    monkeypatch.setattr(agent_gateway, "record_rotation", MagicMock())

    confirmed = confirm_agent_certificate(principal, session, Response())

    assert confirmed == {"confirmed": True}
    assert previous.revoked_at is not None
    session.commit.assert_called_once()



def test_agent_heartbeat_persists_validated_network_identity():
    import asyncio
    import json
    from types import SimpleNamespace
    from unittest.mock import MagicMock
    from uuid import uuid4

    from fastapi import Response
    from starlette.requests import Request

    from persistguard.agent_gateway import agent_heartbeat

    endpoint = SimpleNamespace(
        id=uuid4(), ip_addresses=["10.0.0.9"], mac_addresses=["00:00:00:00:00:09"],
        network_reported_at=None, last_seen=None,
    )
    principal = SimpleNamespace(endpoint=endpoint, organization=SimpleNamespace(id=uuid4()))
    payload = json.dumps({"network": {
        "ip_addresses": ["192.168.1.10", "2001:db8::10", "192.168.1.10"],
        "mac_addresses": ["00:50:56:AA:BB:CC"],
    }}).encode()

    async def receive():
        return {"type": "http.request", "body": payload, "more_body": False}

    request = Request({"type": "http", "method": "POST", "path": "/api/agent/heartbeat", "headers": []}, receive)
    session = MagicMock()
    response = Response()

    result = asyncio.run(agent_heartbeat(principal, session, request, response))

    assert result["endpoint_id"] == str(endpoint.id)
    assert endpoint.ip_addresses == ["192.168.1.10", "2001:db8::10"]
    assert endpoint.mac_addresses == ["00:50:56:aa:bb:cc"]
    assert endpoint.network_reported_at is not None
    assert endpoint.last_seen is not None
    session.commit.assert_called_once()
    assert response.headers["cache-control"] == "no-store"



def test_superseded_certificate_can_only_retry_an_existing_renewal(monkeypatch):
    from types import SimpleNamespace
    from unittest.mock import MagicMock
    from uuid import uuid4

    from cryptography.hazmat.primitives.serialization import Encoding
    from fastapi import HTTPException

    from persistguard.agent_gateway import (
        require_agent_principal,
        require_renewal_principal,
    )
    from persistguard.models import AgentCredential, Endpoint, Organization

    organization_id, endpoint_id = uuid4(), uuid4()
    certificate, public_key = make_endpoint_certificate(endpoint_id)
    serial = format(certificate.serial_number, "x")
    pem = certificate.public_bytes(Encoding.PEM).decode("ascii")
    old = AgentCredential(
        certificate_serial=serial, endpoint_id=endpoint_id, certificate_pem=pem,
        expires_at=certificate.not_valid_after_utc, superseded_at=datetime.now(UTC),
    )
    endpoint = Endpoint(
        id=endpoint_id, organization_id=organization_id, hostname="renewal-retry",
        os_family="windows", status="approved", device_public_key=public_key,
    )
    organization = Organization(
        id=organization_id, name="Renewal tenant", tenant_code="PG-000124",
        agent_capacity=3, status="active", expires_at=None,
    )
    successor = SimpleNamespace(
        endpoint_id=endpoint_id, replaces_serial=serial, revoked_at=None,
        superseded_at=None, expires_at=datetime.now(UTC) + timedelta(days=30),
    )
    secret = "f" * 64
    monkeypatch.setenv("PERSISTGUARD_AGENT_PROXY_SECRET", secret)
    session = MagicMock()
    session.get.side_effect = [old, endpoint, organization]
    session.scalar.return_value = successor
    escaped_cert = quote(pem)

    with pytest.raises(HTTPException) as denied:
        require_agent_principal("SUCCESS", serial, escaped_cert, secret, session)
    assert denied.value.status_code == 403

    session.get.side_effect = [old, endpoint, organization]
    principal = require_renewal_principal("SUCCESS", serial, escaped_cert, secret, session)
    assert principal.credential is old



def test_agent_gateway_identity_route_is_registered_and_rejects_unverified_clients():
    from fastapi.testclient import TestClient

    from persistguard.api import app
    from persistguard.auth import database_session

    previous = app.dependency_overrides.copy()
    app.dependency_overrides[database_session] = lambda: object()
    try:
        with TestClient(app) as client:
            response = client.get("/api/agent/identity")
    finally:
        app.dependency_overrides.clear()
        app.dependency_overrides.update(previous)

    assert response.status_code == 401
