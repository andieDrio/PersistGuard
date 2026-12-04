from datetime import date

import pytest
from pydantic import ValidationError

from persistguard.management import TenantCreate, TenantUpdate


def test_tenant_create_defaults_capacity_and_accepts_expiration():
    tenant = TenantCreate.model_validate({
        "name": "Public Agency",
        "category": "public",
        "agent_capacity": 250,
        "expires_at": "2027-12-31",
    })

    assert tenant.agent_capacity == 250
    assert tenant.expires_at == date(2027, 12, 31)


@pytest.mark.parametrize("capacity", [0, -1, 100001])
def test_tenant_create_rejects_invalid_agent_capacity(capacity):
    with pytest.raises(ValidationError):
        TenantCreate.model_validate({"name": "Invalid Capacity", "agent_capacity": capacity})


def test_tenant_update_distinguishes_omitted_expiration_from_explicit_clear():
    omitted = TenantUpdate.model_validate({
        "name": "Existing Tenant",
        "revision": 3,
        "status": "active",
    })
    cleared = TenantUpdate.model_validate({
        "name": "Existing Tenant",
        "revision": 3,
        "status": "active",
        "expires_at": None,
    })

    assert "expires_at" not in omitted.model_fields_set
    assert "expires_at" in cleared.model_fields_set
    assert cleared.expires_at is None


def test_device_enrollment_rejects_expired_tenant_and_capacity_exhaustion(monkeypatch):
    from datetime import date, timedelta
    from unittest.mock import MagicMock
    from uuid import uuid4

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import Encoding
    from cryptography.x509.oid import NameOID
    from fastapi import HTTPException, Response
    from fastapi.security import HTTPAuthorizationCredentials

    from persistguard import device_enrollment
    from persistguard.device_enrollment import DeviceEnrollmentRequest, enroll_device
    from persistguard.models import Organization

    organization_id = uuid4()
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "tenant-capacity-test")]))
        .sign(key, hashes.SHA256())
    ).public_bytes(Encoding.PEM).decode("ascii")
    request = DeviceEnrollmentRequest(
        organization_id=organization_id,
        hostname="tenant-capacity-test",
        os_family="windows",
        csr=csr,
    )
    credentials = HTTPAuthorizationCredentials(scheme="Bearer", credentials="one-time-token")
    monkeypatch.setattr(device_enrollment, "consume_enrollment_token", lambda *args: True)

    expired_tenant = Organization(
        id=organization_id, name="Expired", tenant_code="PG-000101",
        agent_capacity=1, status="active", expires_at=date.today() - timedelta(days=1),
    )
    session = MagicMock()
    session.scalar.return_value = expired_tenant
    with pytest.raises(HTTPException) as expired:
        enroll_device(request, credentials, session, Response())
    assert expired.value.status_code == 403
    session.add.assert_not_called()

    full_tenant = Organization(
        id=organization_id, name="Full", tenant_code="PG-000102",
        agent_capacity=1, status="active", expires_at=None,
    )
    session = MagicMock()
    session.scalar.side_effect = [full_tenant, 1]
    with pytest.raises(HTTPException) as capacity:
        enroll_device(request, credentials, session, Response())
    assert capacity.value.status_code == 409
    session.add.assert_not_called()



def test_tenant_expiration_cannot_be_created_or_changed_to_a_past_date():
    from datetime import date, timedelta

    with pytest.raises(ValidationError):
        TenantCreate.model_validate({
            "name": "Expired at creation",
            "expires_at": date.today() - timedelta(days=1),
        })

    with pytest.raises(ValidationError):
        TenantUpdate.model_validate({
            "name": "Expired update",
            "revision": 1,
            "status": "active",
            "expires_at": date.today() - timedelta(days=1),
        })



def test_tenant_code_default_compiles_to_postgres_sequence_and_sqlite_fixture_fallback():
    from sqlalchemy.dialects import postgresql, sqlite
    from sqlalchemy.schema import CreateTable

    from persistguard.models import Organization

    postgres_ddl = str(CreateTable(Organization.__table__).compile(dialect=postgresql.dialect()))
    sqlite_ddl = str(CreateTable(Organization.__table__).compile(dialect=sqlite.dialect()))

    assert "nextval('persistguard_tenant_code_seq')" in postgres_ddl
    assert "PG-000001" in sqlite_ddl



@pytest.mark.parametrize(
    ("role", "platform_admin", "expected"),
    [("admin", False, True), ("analyst", False, False), ("viewer", False, False), ("admin", True, True)],
)
def test_session_exposes_explicit_user_management_permission(monkeypatch, role, platform_admin, expected):
    from types import SimpleNamespace
    from uuid import uuid4

    from persistguard import management

    tenant_id = uuid4()
    tenant = SimpleNamespace(id=tenant_id, status="active")
    user = SimpleNamespace(
        role=role,
        organization_active=True,
        organization_id=tenant_id,
        home_organization_id=tenant_id,
    )
    monkeypatch.setattr(management, "platform_allowed", lambda *_: platform_admin)
    monkeypatch.setattr(management, "self_account", lambda *_: object())
    monkeypatch.setattr(management, "profile_data", lambda *_: {"role": role})
    monkeypatch.setattr(management, "tenant_data", lambda *_: {"id": str(tenant_id)})
    monkeypatch.setattr(management, "visible_tenants", lambda *_args, **_kwargs: [])
    session = SimpleNamespace(get=lambda *_: tenant)

    result = management.session_info(user, session)

    assert result["can_manage_users"] is expected
    assert result["can_manage_integrations"] is (role == "admin")
