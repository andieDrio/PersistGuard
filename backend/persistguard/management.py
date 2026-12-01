"""Explicit platform management, tenant-scoped policy, and self-service profile."""
import json
from datetime import datetime, timedelta, timezone
from typing import Annotated, Literal
from uuid import UUID, uuid4

from cryptography.fernet import Fernet
from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel, ConfigDict, Field, SecretStr, StringConstraints
from sqlalchemy import func, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from persistguard.audit import commit_audit_event
from persistguard.auth import (
    AuthenticatedUser,
    database_session,
    linked_account,
    local_identity,
)
from persistguard.integrations import PrivateIntegrationRoute
from persistguard.ioc_matching import IndicatorKind, normalize_indicator
from persistguard.models import (
    AuditEvent,
    CustomAPIIntegration,
    Endpoint,
    Indicator,
    Organization,
    ScanJob,
    TenantGroup,
    User,
)
from persistguard.virustotal import ProviderError, master_key

router = APIRouter(tags=["Administration"], route_class=PrivateIntegrationRoute)
DB = Annotated[Session, Depends(database_session)]
Reader = Annotated[AuthenticatedUser, Depends(local_identity)]
Actor = Annotated[AuthenticatedUser, Depends(linked_account)]
Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=160, pattern=r"^[^\x00-\x1f\x7f]+$")]


def platform_allowed(user, session):
    home = session.get(Organization, user.home_organization_id or user.organization_id)
    return bool(user.platform_admin and user.role == "admin" and home and home.status == "active")


def authorize_platform(user, session, action):
    if not platform_allowed(user, session):
        commit_audit_event(session, user, action, 403)
        raise HTTPException(403, "Platform Admin access required")


def authorize_write(user, session, action, admin=False):
    if not user.organization_active or user.role not in (("admin",) if admin else ("admin", "analyst")):
        commit_audit_event(session, user, action, 403)
        raise HTTPException(403, "Access denied")


def tenant_data(row):
    return {"id": row.id, "name": row.name, "category": row.category, "status": row.status, "revision": row.revision, "created_at": row.created_at}


def visible_tenants(user, session, *, active_only=False):
    statement = select(Organization)
    if not platform_allowed(user, session):
        statement = statement.where(Organization.id == user.organization_id)
    if active_only:
        statement = statement.where(Organization.status == "active")
    return [tenant_data(row) for row in session.scalars(statement.order_by(Organization.name, Organization.id))]


def self_account(user, session, lock=False):
    statement = select(User).where(User.id == user.user_id,
                                   User.organization_id == (user.home_organization_id or user.organization_id))
    row = session.scalar(statement.with_for_update() if lock else statement)
    if row is None:
        raise HTTPException(403, "No active local account")
    return row


def profile_data(row):
    return {"id": row.id, "email": row.email, "display_name": row.display_name or "",
            "role": row.role, "activity_timezone": row.activity_timezone,
            "notifications_enabled": row.notifications_enabled, "revision": row.profile_revision}


@router.get("/api/session")
def session_info(user: Actor, session: DB):
    home = session.get(Organization, user.home_organization_id or user.organization_id)
    if home is None or home.status != "active":
        raise HTTPException(403, "No active local account")
    selected = session.get(Organization, user.organization_id)
    return {"profile": profile_data(self_account(user, session)), "platform_admin": platform_allowed(user, session),
            "tenant": tenant_data(selected), "home_tenant_id": home.id,
            "tenants": visible_tenants(user, session, active_only=True)}


class ProfileUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    revision: int = Field(ge=1)
    display_name: Annotated[str, StringConstraints(strip_whitespace=True, max_length=100, pattern=r"^[^\x00-\x1f\x7f]*$")]
    activity_timezone: Literal["Asia/Singapore", "Asia/Manila", "UTC"]
    notifications_enabled: bool


@router.patch("/api/profile")
def update_profile(data: ProfileUpdate, user: Actor, session: DB):
    if not user.organization_active and not platform_allowed(user, session):
        raise HTTPException(403, "No active local account")
    row = self_account(user, session, True)
    if row.profile_revision != data.revision:
        raise HTTPException(409, "Profile changed. Refresh before saving again.")
    row.display_name, row.activity_timezone = data.display_name or None, "Asia/Manila"
    row.notifications_enabled, row.profile_revision = data.notifications_enabled, row.profile_revision + 1
    commit_audit_event(session, user, "profile.update", 200, target_id=row.id)
    return profile_data(row)


@router.get("/api/tenants")
def list_tenants(user: Actor, session: DB):
    if not user.organization_active and not platform_allowed(user, session):
        raise HTTPException(403, "No active local account")
    protected = set(session.scalars(select(User.organization_id).where(User.platform_admin.is_(True))))
    return {"tenants": [{**row, "protected": row["id"] in protected} for row in visible_tenants(user, session)],
            "can_manage": platform_allowed(user, session), "can_manage_groups": user.role == "admin" and user.organization_active,
            "can_view_groups": user.organization_active,
            "current_tenant_id": user.organization_id,
            "home_tenant_id": user.home_organization_id or user.organization_id}


class TenantCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: Name
    category: Literal["public", "private"] = "private"


class TenantUpdate(TenantCreate):
    category: Literal["public", "private"] | None = None
    revision: int = Field(ge=1)
    status: Literal["active", "suspended"]


class Revision(BaseModel):
    model_config = ConfigDict(extra="forbid")
    revision: int = Field(ge=1)


def tenant_for_update(tenant_id, revision, session):
    row = session.scalar(select(Organization).where(Organization.id == tenant_id).with_for_update())
    if row is None:
        raise HTTPException(404, "Tenant not found")
    if row.revision != revision:
        raise HTTPException(409, "Tenant changed. Refresh before trying again.")
    return row


def protect_operator_tenant(tenant_id, session):
    if session.scalar(select(User.id).where(User.organization_id == tenant_id, User.platform_admin.is_(True)).limit(1)):
        raise HTTPException(409, "An organization hosting Platform Admin accounts cannot be archived or deleted.")


@router.post("/api/tenants", status_code=201)
def create_tenant(data: TenantCreate, user: Actor, session: DB):
    authorize_platform(user, session, "tenants.create")
    row = Organization(name=data.name, category=data.category)
    session.add(row)
    session.flush()
    commit_audit_event(session, user, "tenants.create", 201, target_id=row.id)
    return tenant_data(row)


@router.patch("/api/tenants/{tenant_id}")
def update_tenant(tenant_id: UUID, data: TenantUpdate, user: Actor, session: DB):
    authorize_platform(user, session, "tenants.update")
    row = tenant_for_update(tenant_id, data.revision, session)
    if data.status != "active":
        protect_operator_tenant(tenant_id, session)
    row.name, row.status, row.revision = data.name, data.status, row.revision + 1
    if data.category is not None:
        row.category = data.category
    commit_audit_event(session, user, "tenants.update", 200, target_id=row.id)
    return tenant_data(row)


@router.delete("/api/tenants/{tenant_id}")
def delete_tenant(tenant_id: UUID, data: Revision, user: Actor, session: DB):
    authorize_platform(user, session, "tenants.delete")
    row = tenant_for_update(tenant_id, data.revision, session)
    protect_operator_tenant(tenant_id, session)
    session.delete(row)
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        commit_audit_event(session, user, "tenants.delete", 409, target_id=tenant_id)
        raise HTTPException(409, "Tenant contains records. Archive it to preserve evidence.") from None
    commit_audit_event(session, user, "tenants.delete", 200, target_id=tenant_id)
    return {"deleted": True}


class TenantGroupCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100,
                                            pattern=r"^[^\x00-\x1f\x7f]+$")]


class TenantGroupAssignment(BaseModel):
    model_config = ConfigDict(extra="forbid")
    endpoint_ids: list[UUID] = Field(min_length=1, max_length=500)


def authorize_group_tenant(user, session, tenant_id, *, write=False):
    tenant = session.get(Organization, tenant_id)
    if tenant is None or (not platform_allowed(user, session) and user.organization_id != tenant_id):
        raise HTTPException(404, "Tenant not found")
    if tenant.status != "active":
        raise HTTPException(409, "Tenant is not active")
    if write:
        authorize_write(user, session, "tenant_groups.manage", admin=True)
    return tenant


def tenant_group_data(row, endpoint_count):
    return {"id": row.id, "organization_id": row.organization_id, "name": row.name,
            "created_at": row.created_at, "endpoint_count": endpoint_count}


@router.get("/api/tenants/{tenant_id}/groups")
def list_tenant_groups(tenant_id: UUID, user: Actor, session: DB):
    authorize_group_tenant(user, session, tenant_id)
    rows = session.execute(
        select(TenantGroup, func.count(Endpoint.id).label("endpoint_count"))
        .outerjoin(Endpoint, (Endpoint.group_id == TenantGroup.id) &
                   (Endpoint.organization_id == TenantGroup.organization_id))
        .where(TenantGroup.organization_id == tenant_id)
        .group_by(TenantGroup.id)
        .order_by(TenantGroup.name, TenantGroup.id)
    ).all()
    return {"groups": [tenant_group_data(row[0], row[1]) for row in rows]}


@router.post("/api/tenants/{tenant_id}/groups", status_code=201)
def create_tenant_group(tenant_id: UUID, data: TenantGroupCreate, user: Actor, session: DB):
    authorize_group_tenant(user, session, tenant_id, write=True)
    row = TenantGroup(organization_id=tenant_id, name=data.name)
    session.add(row)
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        raise HTTPException(409, "A group with this name already exists in the tenant") from None
    commit_audit_event(session, user, "tenant_groups.create", 201, target_id=row.id)
    return tenant_group_data(row, 0)


@router.post("/api/tenants/{tenant_id}/groups/{group_id}/endpoints")
def assign_tenant_group_endpoints(tenant_id: UUID, group_id: UUID, data: TenantGroupAssignment,
                                  user: Actor, session: DB):
    authorize_group_tenant(user, session, tenant_id, write=True)
    group = session.scalar(select(TenantGroup).where(
        TenantGroup.id == group_id, TenantGroup.organization_id == tenant_id
    ))
    if group is None:
        raise HTTPException(404, "Group not found")
    endpoints = list(session.scalars(select(Endpoint).where(
        Endpoint.id.in_(data.endpoint_ids), Endpoint.organization_id == tenant_id
    ).with_for_update()))
    if len(endpoints) != len(set(data.endpoint_ids)):
        raise HTTPException(404, "One or more endpoints not found in this tenant")
    for endpoint in endpoints:
        endpoint.group_id = group.id
    commit_audit_event(session, user, "tenant_groups.endpoints.assign", 200, target_id=group.id)
    return {"group_id": group.id, "assigned_endpoint_count": len(endpoints)}


@router.delete("/api/tenants/{tenant_id}/groups/{group_id}")
def delete_tenant_group(tenant_id: UUID, group_id: UUID, user: Actor, session: DB):
    authorize_group_tenant(user, session, tenant_id, write=True)
    group = session.scalar(select(TenantGroup).where(
        TenantGroup.id == group_id, TenantGroup.organization_id == tenant_id
    ).with_for_update())
    if group is None:
        raise HTTPException(404, "Group not found")
    session.execute(update(Endpoint).where(
        Endpoint.group_id == group_id, Endpoint.organization_id == tenant_id
    ).values(group_id=None))
    session.delete(group)
    commit_audit_event(session, user, "tenant_groups.delete", 200, target_id=group_id)
    return {"deleted": True}



def custom_data(row):
    return {"id": row.id, "platform_name": row.platform_name, "revision": row.revision,
            "key_configured": True, "adapter_available": False, "created_at": row.created_at}


class CustomCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    platform_name: Name
    api_key: SecretStr


class CustomUpdate(Revision):
    platform_name: Name
    api_key: SecretStr | None = None


def encrypt_custom_key(user, integration_id, secret):
    value = secret.get_secret_value()
    if not 1 <= len(value) <= 4096 or any(not 33 <= ord(char) <= 126 for char in value):
        raise HTTPException(422, "Enter an API key without whitespace or control characters.")
    try:
        return Fernet(master_key()).encrypt(json.dumps({"organization_id": str(user.organization_id),
                            "integration_id": str(integration_id), "api_key": value}).encode())
    except ProviderError:
        raise HTTPException(503, "Integration secret storage is unavailable. Ask the backend operator to configure it.") from None


def validate_custom_name(name):
    if name.casefold() == "virustotal":
        raise HTTPException(422, "Use the supported VirusTotal connection settings for this platform.")


@router.get("/api/integrations/custom")
def list_custom(user: Reader, session: DB):
    rows = session.scalars(select(CustomAPIIntegration).where(CustomAPIIntegration.organization_id == user.organization_id)
                           .order_by(CustomAPIIntegration.platform_name, CustomAPIIntegration.id))
    return {"integrations": [custom_data(row) for row in rows], "can_manage": user.role == "admin"}


@router.post("/api/integrations/custom", status_code=201)
def create_custom(data: CustomCreate, user: Actor, session: DB):
    authorize_write(user, session, "integrations.custom.create", admin=True)
    validate_custom_name(data.platform_name)
    integration_id = uuid4()
    row = CustomAPIIntegration(id=integration_id, organization_id=user.organization_id, platform_name=data.platform_name,
                              encrypted_key=encrypt_custom_key(user, integration_id, data.api_key))
    session.add(row)
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        raise HTTPException(409, "A custom integration with this platform name already exists.") from None
    commit_audit_event(session, user, "integrations.custom.create", 201, target_id=row.id)
    return custom_data(row)


def custom_for_update(integration_id, revision, user, session):
    row = session.scalar(select(CustomAPIIntegration).where(CustomAPIIntegration.id == integration_id,
                         CustomAPIIntegration.organization_id == user.organization_id).with_for_update())
    if row is None:
        raise HTTPException(404, "Integration not found")
    if row.revision != revision:
        raise HTTPException(409, "Integration changed. Refresh before trying again.")
    return row


@router.patch("/api/integrations/custom/{integration_id}")
def update_custom(integration_id: UUID, data: CustomUpdate, user: Actor, session: DB):
    authorize_write(user, session, "integrations.custom.update", admin=True)
    validate_custom_name(data.platform_name)
    row = custom_for_update(integration_id, data.revision, user, session)
    row.platform_name, row.revision = data.platform_name, row.revision + 1
    if data.api_key is not None:
        row.encrypted_key = encrypt_custom_key(user, row.id, data.api_key)
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        raise HTTPException(409, "A custom integration with this platform name already exists.") from None
    commit_audit_event(session, user, "integrations.custom.update", 200, target_id=row.id)
    return custom_data(row)


@router.delete("/api/integrations/custom/{integration_id}")
def delete_custom(integration_id: UUID, data: Revision, user: Actor, session: DB):
    authorize_write(user, session, "integrations.custom.delete", admin=True)
    row = custom_for_update(integration_id, data.revision, user, session)
    session.delete(row)
    commit_audit_event(session, user, "integrations.custom.delete", 200, target_id=integration_id)
    return {"deleted": True}


def recent_activity(user, session):
    """Bounded real activity; account details are Admin-only."""
    global_scope = platform_allowed(user, session)
    items = []
    def add(kind, record_id, title, tenant, occurred_at, href, severity="info"):
        if occurred_at is not None:
            items.append({"id": f"{kind}:{record_id}", "kind": kind, "title": title, "tenant": tenant,
                          "occurred_at": occurred_at, "href": href, "severity": severity})
    if global_scope:
        for row in session.scalars(select(Organization).order_by(Organization.created_at.desc()).limit(25)):
            add("tenant", row.id, "Tenant created", row.name, row.created_at, "#tenant")
    if user.role == "admin":
        statement = select(User, Organization.name).join(User.organization)
        if not global_scope:
            statement = statement.where(User.organization_id == user.organization_id)
        for row, tenant in session.execute(statement.order_by(User.created_at.desc(), User.id).limit(25)):
            add("account", row.id, f"Account created: {row.display_name or row.email}", tenant, row.created_at, "#tenant")
    statement = select(Endpoint, Organization.name).join(Endpoint.organization)
    if not global_scope:
        statement = statement.where(Endpoint.organization_id == user.organization_id)
    for row, tenant in session.execute(statement.order_by(Endpoint.created_at.desc(), Endpoint.id).limit(25)):
        add("endpoint", row.id, f"Endpoint enrolled: {row.hostname}", tenant, row.created_at, "#endpoints")
    statement = select(ScanJob, Organization.name).join(Organization, Organization.id == ScanJob.organization_id)
    if not global_scope:
        statement = statement.where(ScanJob.organization_id == user.organization_id)
    jobs = session.execute(statement.order_by(ScanJob.created_at.desc(), ScanJob.id).limit(10)).all()
    for job, tenant in jobs:
        if job.status in ("completed", "partial", "failed"):
            add("scan", job.id, f"Scan {job.status}", tenant, job.finished_at or job.created_at, "#scan-history")
    from persistguard.models import DetectionAlert
    statement = select(DetectionAlert, Organization.name).join(Organization, Organization.id == DetectionAlert.organization_id)
    if not global_scope:
        statement = statement.where(DetectionAlert.organization_id == user.organization_id)
    for alert, tenant in session.execute(statement.order_by(DetectionAlert.created_at.desc(),DetectionAlert.id).limit(25)):
        add("alert", alert.id, f"Detection alert: {alert.finding_count} findings on {alert.hostname}", tenant,
            alert.created_at, "#alerts", alert.severity)
    items.sort(key=lambda item: (item["occurred_at"], item["id"]), reverse=True)
    return {"items": items[:50], "has_more": len(items) > 50, "scope": "platform" if global_scope else "tenant"}


@router.get("/api/notifications")
def get_notifications(user: Actor, session: DB):
    if not user.organization_active and not platform_allowed(user, session):
        raise HTTPException(403, "No active local account")
    account = self_account(user, session)
    timestamp = session.scalar(select(func.clock_timestamp()))
    feed = recent_activity(user, session)
    feed["items"] = [item for item in feed["items"] if item["occurred_at"] <= timestamp]
    unread = sum(account.notifications_seen_at is None or item["occurred_at"] > account.notifications_seen_at for item in feed["items"])
    return {**feed, "unread": unread, "enabled": account.notifications_enabled,
            "as_of": timestamp, "seen_at": account.notifications_seen_at}


class ReadNotifications(BaseModel):
    model_config = ConfigDict(extra="forbid")
    as_of: datetime


@router.post("/api/notifications/read")
def mark_notifications_read(data: ReadNotifications, user: Actor, session: DB):
    if not user.organization_active and not platform_allowed(user, session):
        raise HTTPException(403, "No active local account")
    if data.as_of.tzinfo is None:
        raise HTTPException(422, "A timezone-aware activity timestamp is required.")
    timestamp = session.scalar(select(func.clock_timestamp()))
    if data.as_of > timestamp or data.as_of.year < 2000:
        raise HTTPException(422, "Refresh notifications before marking them read.")
    row = self_account(user, session, True)
    row.notifications_seen_at = max(row.notifications_seen_at or data.as_of, data.as_of)
    commit_audit_event(session, user, "notifications.read", 200, target_id=row.id)
    return {"seen_at": row.notifications_seen_at}
