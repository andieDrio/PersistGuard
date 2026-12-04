import json
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from hashlib import sha256
from typing import Annotated, Literal
from uuid import UUID

from cryptography.hazmat.primitives.serialization import Encoding
from fastapi import Depends, FastAPI, HTTPException, Query, Response
from fastapi.exception_handlers import http_exception_handler
from pydantic import BaseModel, Field, StringConstraints
from sqlalchemy import Text, and_, cast, func, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session, load_only
from starlette.exceptions import HTTPException as StarletteHTTPException

from persistguard.agent_gateway import router as agent_gateway_router
from persistguard.alerts import application_lifespan
from persistguard.alerts import counts as alert_counts
from persistguard.alerts import router as alerts_router
from persistguard.attack_coverage import CoverageUseCase, attack_coverage
from persistguard.audit import commit_audit_event
from persistguard.auth import (
    AuthenticatedUser,
    LocalIdentity,
    database_session,
    linked_account,
    local_identity,
)
from persistguard.browser_auth import router as browser_auth_router
from persistguard.client_certificates import (
    CertificateIssuanceError,
    issue_client_certificate,
)
from persistguard.custom_rules import CustomRule
from persistguard.device_enrollment import router as device_enrollment_router
from persistguard.enrollment import TOKEN_LIFETIME, issue_enrollment_token
from persistguard.indicator_catalog import router as indicator_router
from persistguard.integrations import router as integrations_router
from persistguard.ioc_matching import (
    IndicatorKind,
    build_ioc_index,
    normalize_indicator,
)
from persistguard.management import (
    authorize_platform,
    platform_allowed,
    visible_tenants,
)
from persistguard.management import router as management_router
from persistguard.models import (
    AgentCredential,
    CaseFinding,
    CaseRecord,
    CoverageValidation,
    DetectionAlert,
    DetectionRule,
    Endpoint,
    Indicator,
    Organization,
    PublishedDetectionRule,
    ScanJob,
    TenantGroup,
    User,
)
from persistguard.normalize_inventory import ArtifactCommand, Source
from persistguard.readiness import router as readiness_router
from persistguard.rotation import router as rotation_router
from persistguard.rule_yaml import (
    MAX_RULE_YAML_BYTES,
    RuleDefinition,
    RuleYAMLError,
    export_rule_yaml,
    parse_rule_yaml,
)
from persistguard.scan_assessment import assess_scan_report
from persistguard.scan_queue import (
    FULL_SCAN_TYPE,
    SCAN_JOB_SUMMARY_COLUMNS,
    TARGETED_SCAN_SOURCES,
    TERMINAL_SCAN_STATUSES,
    ScanRequest,
    eligible_scan_endpoint,
    lock_scan_endpoint,
    open_scan_job,
)
from persistguard.scan_schedules import router as scan_schedules_router

app = FastAPI(title="PersistGuard", lifespan=application_lifespan)
app.include_router(browser_auth_router)
app.include_router(readiness_router)
app.include_router(device_enrollment_router)
app.include_router(rotation_router)
app.include_router(agent_gateway_router)
app.include_router(scan_schedules_router)
app.include_router(integrations_router)
app.include_router(management_router)
app.include_router(alerts_router)
app.include_router(indicator_router)


@app.exception_handler(StarletteHTTPException)
async def service_error(request, error):
    response = await http_exception_handler(request, error)
    if error.status_code == 503:
        response.headers.setdefault("Retry-After", "5")
        response.headers["Cache-Control"] = "no-store"
    return response


ENDPOINT_HEARTBEAT_WINDOW = timedelta(minutes=2)


@app.get("/healthz", tags=["Health"])
def health() -> dict[str, str]:
    return {"status": "ok"}


def coverage_catalog() -> list[CoverageUseCase]:
    try:
        return attack_coverage()
    except (OSError, ValueError) as error:
        raise HTTPException(status_code=503, detail="XDR coverage baseline unavailable") from error


@app.get("/api/attack-coverage", tags=["Detection Rules"])
def get_attack_coverage(
    user: Annotated[AuthenticatedUser, Depends(local_identity)], response: Response,
) -> list[CoverageUseCase]:
    response.headers["Cache-Control"] = "no-store"
    return coverage_catalog()


@app.get("/api/me", tags=["Identity"])
def me(identity: Annotated[AuthenticatedUser, Depends(local_identity)], response: Response) -> LocalIdentity:
    response.headers["Cache-Control"] = "no-store"
    return LocalIdentity(identity.subject, identity.user_id, identity.organization_id)


@dataclass(frozen=True)
class UserSummary:
    id: UUID
    email: str
    role: str


def require_admin(session: Session, user: AuthenticatedUser, action: str) -> None:
    if not user.organization_active or user.role != "admin":
        commit_audit_event(session, user, action, 403)
        detail = "Administrator access required" if user.organization_active else "No active local account"
        raise HTTPException(status_code=403, detail=detail)


def authorize_user_list(
    user: Annotated[AuthenticatedUser, Depends(linked_account)],
    session: Annotated[Session, Depends(database_session)],
) -> AuthenticatedUser:
    require_admin(session, user, "users.list")
    return user


@app.get("/api/users", tags=["Users"])
def list_users(
    admin: Annotated[AuthenticatedUser, Depends(authorize_user_list)],
    session: Annotated[Session, Depends(database_session)],
    response: Response,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0, le=2_147_483_647)] = 0,
) -> list[UserSummary]:
    statement = (
        select(User.id, User.email, User.role)
        .where(User.organization_id == admin.organization_id)
        .order_by(User.id)
        .limit(limit)
        .offset(offset)
    )
    users = [UserSummary(row.id, row.email, row.role) for row in session.execute(statement)]
    commit_audit_event(session, admin, "users.list", 200)
    response.headers["Cache-Control"] = "no-store"
    return users


@dataclass(frozen=True)
class EnrollmentInvitation:
    token: str = field(repr=False)
    organization_id: UUID
    expires_in_seconds: int


@app.post("/api/enrollment-tokens", tags=["Enrollment"], status_code=201)
def create_enrollment_token(
    user: Annotated[AuthenticatedUser, Depends(linked_account)],
    session: Annotated[Session, Depends(database_session)],
    response: Response,
) -> EnrollmentInvitation:
    action = "enrollment_tokens.issue"
    require_admin(session, user, action)
    try:
        token = issue_enrollment_token(session, user.organization_id)
    except ValueError as error:
        commit_audit_event(session, user, action, 403)
        raise HTTPException(status_code=403, detail="No active local account") from error
    except SQLAlchemyError as error:
        raise HTTPException(status_code=503, detail="Enrollment token issuance unavailable") from error

    commit_audit_event(session, user, action, 201)
    response.headers["Cache-Control"] = "no-store"
    return EnrollmentInvitation(token, user.organization_id, int(TOKEN_LIFETIME.total_seconds()))


@dataclass(frozen=True)
class DeviceCertificate:
    endpoint_id: UUID
    certificate_pem: str
    certificate_serial: str
    expires_at: datetime


@app.put("/api/endpoints/{endpoint_id}/client-certificate", tags=["Enrollment"], status_code=201,
         responses={200: {"model": DeviceCertificate, "description": "Existing client certificate"}})
def approve_device_certificate(
    endpoint_id: UUID,
    user: Annotated[AuthenticatedUser, Depends(linked_account)],
    session: Annotated[Session, Depends(database_session)],
    response: Response,
) -> DeviceCertificate:
    action = "agent_credentials.issue"
    require_admin(session, user, action)
    response.headers["Cache-Control"] = "no-store"
    try:
        endpoint = session.scalar(
            select(Endpoint).where(
                Endpoint.id == endpoint_id, Endpoint.organization_id == user.organization_id,
            ).with_for_update()
        )
        if endpoint is None:
            raise HTTPException(status_code=404, detail="Endpoint not found")

        tenant = session.scalar(select(Organization).where(
            Organization.id == user.organization_id
        ).with_for_update())
        today = datetime.now(UTC).date()
        if tenant is None or tenant.status != "active" or (tenant.expires_at is not None and tenant.expires_at < today):
            raise HTTPException(status_code=403, detail="Tenant is inactive or expired")

        if endpoint.status == "approved":
            credential = session.scalar(select(AgentCredential).where(
                AgentCredential.endpoint_id == endpoint_id, AgentCredential.revoked_at.is_(None),
                AgentCredential.superseded_at.is_(None),
                AgentCredential.expires_at > datetime.now(UTC),
            ))
            if credential is None:
                raise HTTPException(status_code=409, detail="Endpoint has no current certificate")
            response.status_code = 200
            return DeviceCertificate(endpoint_id, credential.certificate_pem,
                                     credential.certificate_serial, credential.expires_at.astimezone(UTC))

        if endpoint.status != "pending" or endpoint.device_public_key is None:
            raise HTTPException(status_code=409, detail="Endpoint is not awaiting certificate approval")
        non_revoked_count = session.scalar(
            select(func.count()).select_from(Endpoint).where(
                Endpoint.organization_id == tenant.id, Endpoint.status != "revoked"
            )
        ) or 0
        if non_revoked_count > tenant.agent_capacity:
            raise HTTPException(status_code=409, detail="Tenant agent capacity is exceeded; adjust capacity or revoke pending endpoints")

        cert = issue_client_certificate(endpoint_id, endpoint.device_public_key)
        result = DeviceCertificate(endpoint_id, cert.public_bytes(Encoding.PEM).decode("ascii"),
                                   format(cert.serial_number, "x"), cert.not_valid_after_utc)
        session.add(AgentCredential(endpoint_id=endpoint_id, certificate_serial=result.certificate_serial,
                                    certificate_pem=result.certificate_pem, expires_at=result.expires_at))
        endpoint.status = "approved"
        commit_audit_event(session, user, action, 201, target_id=endpoint_id)
    except (CertificateIssuanceError, SQLAlchemyError) as error:
        raise HTTPException(status_code=503, detail="Client certificate issuance unavailable") from error
    return result


@app.post("/api/endpoints/{endpoint_id}/revoke", tags=["Enrollment"])
def revoke_endpoint(
    endpoint_id: UUID,
    user: Annotated[AuthenticatedUser, Depends(linked_account)],
    session: Annotated[Session, Depends(database_session)],
    response: Response,
) -> dict[str, str]:
    action = "endpoints.revoke"
    require_admin(session, user, action)
    response.headers["Cache-Control"] = "no-store"
    result = {"endpoint_id": str(endpoint_id), "status": "revoked"}
    try:
        endpoint = session.scalar(select(Endpoint).where(
            Endpoint.id == endpoint_id, Endpoint.organization_id == user.organization_id,
        ).with_for_update())
        if endpoint is None:
            raise HTTPException(status_code=404, detail="Endpoint not found")
        if endpoint.status == "revoked":
            return result
        if endpoint.status != "approved":
            raise HTTPException(status_code=409, detail="Only approved endpoints can be revoked")

        endpoint.status = "revoked"
        session.execute(update(AgentCredential).where(
            AgentCredential.endpoint_id == endpoint_id, AgentCredential.revoked_at.is_(None),
        ).values(revoked_at=func.statement_timestamp()))
        session.execute(update(ScanJob).where(
            ScanJob.endpoint_id == endpoint_id, ScanJob.organization_id == user.organization_id,
            ScanJob.status.not_in(TERMINAL_SCAN_STATUSES),
        ).values(status="canceled", finished_at=func.statement_timestamp()))
        commit_audit_event(session, user, action, 200, target_id=endpoint_id)
    except SQLAlchemyError as error:
        raise HTTPException(status_code=503, detail="Endpoint revocation unavailable") from error
    return result


@dataclass(frozen=True)
class ScanJobSummary:
    id: UUID
    organization_id: UUID
    endpoint_id: UUID
    scan_type: str
    status: str
    created_at: datetime
    schedule_id: UUID | None


@dataclass(frozen=True)
class ScanTarget:
    id: UUID
    hostname: str
    last_seen: datetime | None
    connected: bool


@dataclass(frozen=True)
class ScanTargets:
    can_manage: bool
    can_onboard: bool
    endpoints: list[ScanTarget]


@app.get("/api/scan-targets", tags=["Scans"])
def list_scan_targets(
    user: Annotated[AuthenticatedUser, Depends(local_identity)],
    session: Annotated[Session, Depends(database_session)],
    response: Response,
    query: Annotated[str, Query(max_length=253)] = "",
) -> ScanTargets:
    recent = Endpoint.last_seen >= datetime.now(UTC) - ENDPOINT_HEARTBEAT_WINDOW
    statement = select(Endpoint.id, Endpoint.hostname, Endpoint.last_seen, recent.is_(True).label("connected")).where(
        Endpoint.organization_id == user.organization_id, Endpoint.status == "approved", Endpoint.os_family == "windows",
    )
    if query.strip():
        statement = statement.where(Endpoint.hostname.icontains(query.strip(), autoescape=True))
    targets = session.execute(statement.order_by(Endpoint.hostname, Endpoint.id).limit(100))
    response.headers["Cache-Control"] = "no-store"
    return ScanTargets(user.role in {"admin", "analyst"}, user.role == "admin", [ScanTarget(*row) for row in targets])


@dataclass(frozen=True)
class EndpointSummary:
    id: UUID
    hostname: str
    os_family: str
    status: str
    created_at: datetime
    has_device_key: bool


@app.get("/api/endpoints", tags=["Enrollment"])
def list_enrollment_endpoints(
    user: Annotated[AuthenticatedUser, Depends(local_identity)],
    session: Annotated[Session, Depends(database_session)],
    response: Response,
    status: Literal["pending", "approved", "revoked"] = "pending",
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0, le=2_147_483_647)] = 0,
) -> list[EndpointSummary]:
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Administrator access required")
    statement = select(
        Endpoint.id, Endpoint.hostname, Endpoint.os_family, Endpoint.status, Endpoint.created_at,
        Endpoint.device_public_key.is_not(None).label("has_device_key"),
    ).where(Endpoint.organization_id == user.organization_id, Endpoint.status == status)
    statement = statement.order_by(Endpoint.created_at.desc(), Endpoint.id.desc()).limit(limit).offset(offset)
    response.headers["Cache-Control"] = "no-store"
    return [EndpointSummary(*row) for row in session.execute(statement)]


CaseStatus = Literal["new", "in_progress", "resolved"]
WorkspaceSection = Literal["dashboard", "cases", "endpoints", "tenant", "iocs"]
WORKSPACE_PAGE_SIZE = 50


@app.get("/api/workspace", tags=["Workspace"])
def workspace_snapshot(
    user: Annotated[AuthenticatedUser, Depends(local_identity)],
    session: Annotated[Session, Depends(database_session)],
    response: Response,
    section: WorkspaceSection = "dashboard",
    offset: Annotated[int, Query(ge=0, le=2_147_483_647)] = 0,
    case_query: Annotated[str, Query(max_length=200, pattern=r"^[^\x00]*$")] = "",
    tenant_id: UUID | None = None,
    all_tenants: bool = False,
    endpoint_query: Annotated[str, Query(max_length=250)] = "",
) -> dict:
    organization = session.get(Organization, user.organization_id)
    if organization is None or organization.status != "active":
        raise HTTPException(status_code=403, detail="No active local account")

    now = datetime.now(UTC)
    recent = (Endpoint.last_seen >= now - ENDPOINT_HEARTBEAT_WINDOW) & Endpoint.organization_id.in_(select(Organization.id).where(Organization.status == "active"))
    approved = Endpoint.status == "approved"
    platform = platform_allowed(user, session)
    selected_endpoint_tenant = organization.id
    if all_tenants or (tenant_id is not None and tenant_id != organization.id):
        authorize_platform(user, session, "endpoints.tenant_filter")
    if tenant_id is not None:
        if session.get(Organization, tenant_id) is None:
            raise HTTPException(404, "Tenant not found")
        selected_endpoint_tenant = tenant_id
    global_overview = section == "dashboard" and platform
    endpoint_scope = True if global_overview or (section == "endpoints" and all_tenants) else Endpoint.organization_id == selected_endpoint_tenant
    if section == "endpoints" and endpoint_query.strip():
        term = endpoint_query.strip()
        compact = "".join(character for character in term.lower() if character not in ":-.")
        network_match = cast(Endpoint.ip_addresses, Text).icontains(term, autoescape=True)
        if compact and all(character in "0123456789abcdef" for character in compact):
            network_match |= func.replace(cast(Endpoint.mac_addresses, Text), ":", "").icontains(compact, autoescape=True)
        endpoint_scope = and_(endpoint_scope, Endpoint.hostname.icontains(term, autoescape=True) | network_match)
    case_scope = CaseRecord.organization_id == organization.id
    if global_overview:
        case_scope = True
    if section == "cases" and case_query.strip():
        case_scope = case_scope & CaseRecord.title.icontains(case_query.strip(), autoescape=True)
    indicator_scope = True if global_overview else Indicator.organization_id == organization.id
    response.headers["Cache-Control"] = "no-store"

    result: dict = {"tenant": {"name": organization.name, "count": 1},
                    "can_manage": user.role in {"admin", "analyst"}, "platform_admin": platform}
    if platform and section in ("dashboard", "tenant", "endpoints"):
        result["tenant_options"] = visible_tenants(user, session)
        result["tenant"]["count"] = len(result["tenant_options"])
    if section == "dashboard":
        result["alert_counts"] = alert_counts(session, True if platform else DetectionAlert.organization_id == organization.id)
        result["overview_scope"] = "platform" if platform else "tenant"
        result["new_tenants"] = session.scalar(select(func.count()).select_from(Organization).where(
            Organization.created_at >= now - timedelta(hours=24), True if platform else Organization.id == organization.id))
    if section in ("dashboard", "endpoints"):
        counts = session.execute(select(
            func.count().label("total"),
            func.count().filter(Endpoint.created_at >= now - timedelta(hours=24)).label("new_installed"),
            func.count().filter(approved, recent).label("connected"),
            func.count().filter(approved, recent.is_not(True)).label("disconnected"),
        ).where(endpoint_scope)).mappings().one()
        result["endpoint_counts"] = dict(counts)
        os_counts = session.execute(select(
            func.count().filter(Endpoint.os_family == "windows").label("windows"),
            func.count().filter(Endpoint.os_family == "macos").label("macos"),
            func.count().filter(Endpoint.os_family == "linux").label("linux"),
            func.count().filter(Endpoint.os_family.in_(("server", "windows_server", "linux_server", "macos_server"))).label("server"),
            func.count().filter(Endpoint.os_family == "android").label("android"),
            func.count().filter(Endpoint.os_family == "ios").label("ios"),
        ).where(endpoint_scope)).mappings().one()
        result["os_counts"] = dict(os_counts)
    if section in ("dashboard", "cases"):
        case_counts = {"new": 0, "in_progress": 0, "resolved": 0}
        case_counts.update(dict(session.execute(select(CaseRecord.status, func.count())
                                                 .where(case_scope).group_by(CaseRecord.status)).all()))
        result["case_counts"] = case_counts
    if section == "dashboard":
        # Cases are ranked by the highest score of their attached detection alerts.
        # CaseFinding is the supported relationship between a case and scan evidence.
        case_score = (
            select(func.max(DetectionAlert.score))
            .select_from(CaseFinding)
            .join(
                DetectionAlert,
                and_(
                    DetectionAlert.scan_job_id == CaseFinding.scan_job_id,
                    DetectionAlert.organization_id == CaseFinding.organization_id,
                ),
            )
            .where(
                CaseFinding.case_id == CaseRecord.id,
                CaseFinding.organization_id == CaseRecord.organization_id,
            )
            .correlate(CaseRecord)
            .scalar_subquery()
        )
        case_issue_count = (
            select(func.count(func.distinct(DetectionAlert.id)))
            .select_from(CaseFinding)
            .join(
                DetectionAlert,
                and_(
                    DetectionAlert.scan_job_id == CaseFinding.scan_job_id,
                    DetectionAlert.organization_id == CaseFinding.organization_id,
                ),
            )
            .where(
                CaseFinding.case_id == CaseRecord.id,
                CaseFinding.organization_id == CaseRecord.organization_id,
            )
            .correlate(CaseRecord)
            .scalar_subquery()
        )
        open_case_rows = session.execute(
            select(
                CaseRecord.id,
                CaseRecord.title,
                CaseRecord.status,
                CaseRecord.created_at,
                case_score.label("score"),
                case_issue_count.label("issue_count"),
            )
            .where(case_scope, CaseRecord.status != "resolved")
            .order_by(case_score.desc().nullslast(), CaseRecord.created_at.desc(), CaseRecord.id.desc())
            .limit(10)
        ).mappings().all()

        open_case_ids = [row["id"] for row in open_case_rows]
        case_alert_rows = []
        if open_case_ids:
            case_alert_rows = session.execute(
                select(
                    CaseFinding.case_id,
                    DetectionAlert.id,
                    DetectionAlert.severity,
                    DetectionAlert.hostname,
                    DetectionAlert.score,
                )
                .join(
                    DetectionAlert,
                    and_(
                        DetectionAlert.scan_job_id == CaseFinding.scan_job_id,
                        DetectionAlert.organization_id == CaseFinding.organization_id,
                    ),
                )
                .join(
                    CaseRecord,
                    and_(
                        CaseRecord.id == CaseFinding.case_id,
                        CaseRecord.organization_id == CaseFinding.organization_id,
                    ),
                )
                .where(CaseRecord.id.in_(open_case_ids), case_scope)
            ).all()

        severity_rank = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
        case_alerts = {}
        for case_id, alert_id, severity, hostname, score in case_alert_rows:
            item = case_alerts.setdefault(case_id, {"ids": set(), "severity": None, "hostname": None, "score": 0})
            item["ids"].add(alert_id)
            if severity_rank.get(severity, 0) > severity_rank.get(item["severity"], 0):
                item["severity"] = severity
            if score >= item["score"]:
                item["score"] = score
                item["hostname"] = hostname

        result["top_open_cases"] = [
            {
                "id": row["id"],
                "title": row["title"],
                "status": row["status"],
                "created_at": row["created_at"],
                "issue_count": row["issue_count"] or 0,
                "score": row["score"],
                "severity": case_alerts.get(row["id"], {}).get("severity"),
                "hostname": case_alerts.get(row["id"], {}).get("hostname"),
            }
            for row in open_case_rows
        ]

        host_scope = DetectionAlert.detected_at >= now - timedelta(days=30)
        if not global_overview:
            host_scope = and_(host_scope, DetectionAlert.organization_id == organization.id)
        host_rows = session.execute(
            select(
                DetectionAlert.hostname,
                func.count(func.distinct(CaseRecord.id)).label("cases"),
                func.count(func.distinct(CaseRecord.id)).filter(CaseRecord.status != "resolved").label("open_cases"),
                func.count(func.distinct(CaseRecord.id)).filter(CaseRecord.status == "resolved").label("resolved_cases"),
            )
            .select_from(DetectionAlert)
            .join(
                CaseFinding,
                and_(
                    CaseFinding.scan_job_id == DetectionAlert.scan_job_id,
                    CaseFinding.organization_id == DetectionAlert.organization_id,
                ),
            )
            .join(
                CaseRecord,
                and_(
                    CaseRecord.id == CaseFinding.case_id,
                    CaseRecord.organization_id == CaseFinding.organization_id,
                ),
            )
            .where(host_scope, case_scope)
            .group_by(DetectionAlert.hostname)
            .order_by(func.count(func.distinct(CaseRecord.id)).desc(), DetectionAlert.hostname.asc())
            .limit(10)
        ).mappings().all()
        result["top_hosts"] = [dict(row) for row in host_rows]
    if section in ("dashboard", "iocs"):
        result["indicator_count"] = session.scalar(select(func.count()).select_from(Indicator).where(indicator_scope))

    if section == "endpoints":
        rows = session.execute(select(
            Endpoint.id, Endpoint.hostname, Endpoint.os_family, Endpoint.status, Endpoint.created_at,
            Endpoint.last_seen, (approved & recent).is_(True).label("connected"),
            Endpoint.ip_addresses, Endpoint.mac_addresses, Endpoint.network_reported_at,
            Endpoint.organization_id, Endpoint.group_id, TenantGroup.name.label("group_name"), Organization.name.label("tenant_name"),
        ).join(Organization, Organization.id == Endpoint.organization_id).outerjoin(
            TenantGroup, and_(TenantGroup.id == Endpoint.group_id, TenantGroup.organization_id == Endpoint.organization_id)
        ).where(endpoint_scope).order_by(Endpoint.created_at.desc(), Endpoint.id.desc())
            .offset(offset).limit(WORKSPACE_PAGE_SIZE)).mappings()
        result["endpoints"] = [dict(row) for row in rows]
    elif section == "cases":
        rows = session.scalars(select(CaseRecord).where(case_scope)
                               .order_by(CaseRecord.created_at.desc(), CaseRecord.id.desc())
                               .offset(offset).limit(WORKSPACE_PAGE_SIZE)).all()
        case_ids = [row.id for row in rows]
        case_alert_rows = []
        if case_ids:
            case_alert_rows = session.execute(
                select(
                    CaseFinding.case_id,
                    DetectionAlert.id,
                    DetectionAlert.severity,
                    DetectionAlert.hostname,
                    DetectionAlert.score,
                )
                .join(
                    DetectionAlert,
                    and_(
                        DetectionAlert.scan_job_id == CaseFinding.scan_job_id,
                        DetectionAlert.organization_id == CaseFinding.organization_id,
                    ),
                )
                .where(CaseFinding.case_id.in_(case_ids), CaseFinding.organization_id == organization.id)
            ).all()
        severity_rank = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
        case_alerts = {}
        for case_id, alert_id, severity, hostname, score in case_alert_rows:
            item = case_alerts.setdefault(case_id, {"ids": set(), "severity": None, "hostname": None, "score": 0})
            item["ids"].add(alert_id)
            if severity_rank.get(severity, 0) > severity_rank.get(item["severity"], 0):
                item["severity"] = severity
            if score >= item["score"]:
                item["score"] = score
                item["hostname"] = hostname
        result["cases"] = [
            {
                "id": row.id,
                "title": row.title,
                "status": row.status,
                "created_at": row.created_at,
                "alert_count": len(case_alerts.get(row.id, {}).get("ids", set())),
                "alert_severity": case_alerts.get(row.id, {}).get("severity"),
                "alert_hostname": case_alerts.get(row.id, {}).get("hostname"),
                "alert_score": case_alerts.get(row.id, {}).get("score") or None,
            }
            for row in rows
        ]
    elif section == "iocs":
        rows = session.scalars(select(Indicator).where(indicator_scope)
                               .order_by(Indicator.created_at.desc(), Indicator.id.desc())
                               .offset(offset).limit(WORKSPACE_PAGE_SIZE))
        result["indicators"] = [{"id": row.id, "kind": row.kind, "value": row.value} for row in rows]
    return result


class NewCase(BaseModel):
    title: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200, pattern=r"^[^\x00]+$")]


class CaseUpdate(BaseModel):
    status: CaseStatus


class NewIndicator(BaseModel):
    kind: IndicatorKind
    value: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=2048)]


def authorize_workspace_write(session: Session, user: AuthenticatedUser, action: str) -> None:
    if not user.organization_active or user.role not in {"admin", "analyst"}:
        commit_audit_event(session, user, action, 403)
        raise HTTPException(status_code=403, detail="Active admin or analyst access required")


ValidationResult = Literal["passed", "failed", "inconclusive"]
VALIDATION_PAGE_SIZE = 25


class NewCoverageValidation(BaseModel):
    result: ValidationResult
    tested_on: date
    reference: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=500, pattern=r"^[^\x00]+$")]


class CoverageValidationSummary(NewCoverageValidation):
    id: UUID
    recorded_by: UUID
    recorded_role: Literal["admin", "analyst"]
    recorded_at: datetime


class CoverageValidationPage(BaseModel):
    can_manage: bool
    records: list[CoverageValidationSummary]
    next_offset: int | None


def verify_coverage_use_case(use_case_id: str) -> None:
    if not any(row.id == use_case_id for row in coverage_catalog()):
        raise HTTPException(status_code=404, detail="Coverage use case not found")


class LatestCoverageValidation(BaseModel):
    use_case_id: str
    result: ValidationResult
    tested_on: date
    recorded_at: datetime


@app.get("/api/attack-coverage/latest-validations", tags=["Detection Rules"])
def latest_coverage_validations(
    user: Annotated[AuthenticatedUser, Depends(local_identity)],
    session: Annotated[Session, Depends(database_session)],
    response: Response,
) -> list[LatestCoverageValidation]:
    # One tenant-scoped query for the matrix, rather than one request per row.
    # Test date determines latest; timestamp and ID break same-day ties.
    ranked = select(
        CoverageValidation.use_case_id,
        CoverageValidation.result,
        CoverageValidation.tested_on,
        CoverageValidation.recorded_at,
        func.row_number().over(
            partition_by=CoverageValidation.use_case_id,
            order_by=(CoverageValidation.tested_on.desc(),
                      CoverageValidation.recorded_at.desc(), CoverageValidation.id.desc()),
        ).label("rank"),
    ).where(CoverageValidation.organization_id == user.organization_id).subquery()
    rows = session.execute(select(
        ranked.c.use_case_id, ranked.c.result, ranked.c.tested_on, ranked.c.recorded_at,
    ).where(ranked.c.rank == 1)).all()
    response.headers["Cache-Control"] = "no-store"
    return [LatestCoverageValidation(use_case_id=row.use_case_id, result=row.result,
                                     tested_on=row.tested_on, recorded_at=row.recorded_at)
            for row in rows]


@app.get("/api/attack-coverage/{use_case_id}/validations", tags=["Detection Rules"])
def list_coverage_validations(
    use_case_id: str,
    user: Annotated[AuthenticatedUser, Depends(local_identity)],
    session: Annotated[Session, Depends(database_session)],
    response: Response,
    offset: Annotated[int, Query(ge=0, le=2_147_483_621)] = 0,
) -> CoverageValidationPage:
    verify_coverage_use_case(use_case_id)
    statement = select(CoverageValidation).where(CoverageValidation.organization_id == user.organization_id,
                                                 CoverageValidation.use_case_id == use_case_id)
    rows = session.scalars(statement.order_by(CoverageValidation.tested_on.desc(), CoverageValidation.recorded_at.desc(),
                                             CoverageValidation.id.desc()).offset(offset).limit(VALIDATION_PAGE_SIZE + 1)).all()
    response.headers["Cache-Control"] = "no-store"
    return CoverageValidationPage(can_manage=user.role in {"admin", "analyst"},
                                  records=[CoverageValidationSummary.model_validate(row, from_attributes=True)
                                           for row in rows[:VALIDATION_PAGE_SIZE]],
                                  next_offset=offset + VALIDATION_PAGE_SIZE if len(rows) > VALIDATION_PAGE_SIZE else None)


@app.post("/api/attack-coverage/{use_case_id}/validations", tags=["Detection Rules"], status_code=201,
          responses={200: {"model": CoverageValidationSummary, "description": "Existing deployment test record"}})
def record_coverage_validation(
    use_case_id: str, data: NewCoverageValidation,
    user: Annotated[AuthenticatedUser, Depends(linked_account)],
    session: Annotated[Session, Depends(database_session)],
    response: Response,
) -> CoverageValidationSummary:
    action = "coverage.validations.record"
    authorize_workspace_write(session, user, action)
    verify_coverage_use_case(use_case_id)
    statement = pg_insert(CoverageValidation).values(
        organization_id=user.organization_id, use_case_id=use_case_id, recorded_by=user.user_id,
        recorded_role=user.role, **data.model_dump(),
    ).on_conflict_do_nothing(constraint="uq_coverage_validation_test").returning(CoverageValidation)
    row = session.scalar(statement)
    response.headers["Cache-Control"] = "no-store"
    if row is not None:
        result = CoverageValidationSummary.model_validate(row, from_attributes=True)
        commit_audit_event(session, user, action, 201, target_id=row.id)
        return result
    existing = session.scalars(select(CoverageValidation).where(
        CoverageValidation.organization_id == user.organization_id, CoverageValidation.use_case_id == use_case_id,
        CoverageValidation.tested_on == data.tested_on, CoverageValidation.result == data.result,
        CoverageValidation.reference == data.reference,
    )).one()
    response.status_code = 200
    return CoverageValidationSummary.model_validate(existing, from_attributes=True)


@app.post("/api/workspace/cases", tags=["Workspace"], status_code=201)
def create_case(
    data: NewCase,
    user: Annotated[AuthenticatedUser, Depends(linked_account)],
    session: Annotated[Session, Depends(database_session)],
) -> dict:
    action = "cases.create"
    authorize_workspace_write(session, user, action)
    record = CaseRecord(organization_id=user.organization_id, title=data.title)
    session.add(record)
    session.flush()
    result = {"id": record.id, "title": record.title, "status": record.status}
    commit_audit_event(session, user, action, 201, target_id=record.id)
    return result


@app.patch("/api/workspace/cases/{case_id}", tags=["Workspace"])
def update_case(
    case_id: UUID,
    data: CaseUpdate,
    user: Annotated[AuthenticatedUser, Depends(linked_account)],
    session: Annotated[Session, Depends(database_session)],
) -> dict:
    action = "cases.update"
    authorize_workspace_write(session, user, action)
    row = session.execute(update(CaseRecord).where(CaseRecord.id == case_id,
                                                  CaseRecord.organization_id == user.organization_id)
                          .values(status=data.status).returning(CaseRecord.id, CaseRecord.title, CaseRecord.status)
                          ).mappings().one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail="Case not found")
    commit_audit_event(session, user, action, 200, target_id=case_id)
    return dict(row)


@app.post("/api/workspace/iocs", tags=["Workspace"], status_code=201)
def add_indicator(
    data: NewIndicator,
    user: Annotated[AuthenticatedUser, Depends(linked_account)],
    session: Annotated[Session, Depends(database_session)],
) -> dict:
    action = "indicators.create"
    authorize_workspace_write(session, user, action)
    try:
        value = normalize_indicator(data.kind, data.value)
    except ValueError as error:
        raise HTTPException(status_code=422, detail="Enter a valid indicator for the selected type") from error
    indicator = Indicator(organization_id=user.organization_id, kind=data.kind, value=value)
    session.add(indicator)
    try:
        session.flush()
    except IntegrityError as error:
        raise HTTPException(status_code=409, detail="Indicator already exists") from error
    result = {"id": indicator.id, "kind": indicator.kind, "value": indicator.value}
    commit_audit_event(session, user, action, 201, target_id=indicator.id)
    return result


class RuleRevision(BaseModel):
    revision: Annotated[int, Field(ge=1, strict=True)]


class RuleSample(BaseModel):
    path: Annotated[str, StringConstraints(max_length=2048)]
    command: Annotated[str, StringConstraints(max_length=4096)] = ""


class RuleDraftDefinition(RuleDefinition):
    samples: Annotated[list[RuleSample], Field(min_length=1, max_length=20)] | None = (
        None
    )


class RuleEdit(RuleDraftDefinition, RuleRevision):
    pass


class RuleActivation(RuleRevision):
    enabled: bool


class RuleTest(RuleRevision):
    samples: Annotated[list[RuleSample], Field(min_length=1, max_length=20)]


class RuleDraftTest(RuleDefinition):
    samples: Annotated[list[RuleSample], Field(min_length=1, max_length=20)]


class RuleSummary(RuleDefinition, RuleRevision):
    id: UUID
    tested: bool
    enabled: bool
    draft_version: int
    published_version: int | None


class PublishedRuleSummary(RuleDefinition):
    version: int
    published_at: datetime | None


class RuleList(BaseModel):
    can_manage: bool
    rules: list[RuleSummary]


class RuleTestResult(BaseModel):
    rule: RuleSummary
    matched_indices: list[int]


class RuleDraftTestResult(BaseModel):
    matched_indices: list[int]


RULE_LIMIT = 100


def summarize_rule(rule: DetectionRule) -> RuleSummary:
    return RuleSummary.model_validate(rule, from_attributes=True)


def matching_rule(rule: DetectionRule | PublishedDetectionRule) -> CustomRule:
    return CustomRule(rule.name, rule.source, rule.field, rule.pattern, rule.score)


def matched_sample_indices(
    rule: RuleDefinition, samples: list[RuleSample]
) -> list[int]:
    condition = CustomRule(rule.name, rule.source, rule.field, rule.pattern, rule.score)
    return [
        index
        for index, sample in enumerate(samples)
        if condition.matches(
            sample.path,
            [ArtifactCommand(command_line=sample.command)] if sample.command else [],
        )
    ]


def rule_for_update(session: Session, user: AuthenticatedUser, rule_id: UUID, revision: int, action: str) -> DetectionRule:
    require_admin(session, user, action)
    rule = session.scalar(select(DetectionRule).where(DetectionRule.id == rule_id,
                                                     DetectionRule.organization_id == user.organization_id).with_for_update())
    if rule is None:
        raise HTTPException(status_code=404, detail="Detection rule not found")
    if rule.revision != revision:
        raise HTTPException(status_code=409, detail="This rule changed. Refresh the rules and try again.")
    return rule


@app.get("/api/detection-rules", tags=["Detection Rules"])
def list_detection_rules(
    user: Annotated[AuthenticatedUser, Depends(local_identity)],
    session: Annotated[Session, Depends(database_session)],
    response: Response,
) -> RuleList:
    rules = session.scalars(select(DetectionRule).where(DetectionRule.organization_id == user.organization_id)
                            .order_by(DetectionRule.name, DetectionRule.id))
    response.headers["Cache-Control"] = "no-store"
    return RuleList(can_manage=user.role == "admin", rules=[summarize_rule(rule) for rule in rules])


@app.get("/api/detection-rules/{rule_id}/versions", tags=["Detection Rules"])
def list_detection_rule_versions(
    rule_id: UUID,
    user: Annotated[AuthenticatedUser, Depends(local_identity)],
    session: Annotated[Session, Depends(database_session)],
    response: Response,
    before: Annotated[int | None, Query(ge=1)] = None,
) -> list[PublishedRuleSummary]:
    rule = session.scalar(select(DetectionRule.id).where(DetectionRule.id == rule_id,
                                                        DetectionRule.organization_id == user.organization_id))
    if rule is None:
        raise HTTPException(status_code=404, detail="Detection rule not found")
    statement = select(PublishedDetectionRule).where(PublishedDetectionRule.rule_id == rule)
    if before is not None:
        statement = statement.where(PublishedDetectionRule.version < before)
    response.headers["Cache-Control"] = "no-store"
    return [PublishedRuleSummary.model_validate(item, from_attributes=True) for item in session.scalars(
        statement.order_by(PublishedDetectionRule.version.desc()).limit(25))]


class RuleYAMLExport(BaseModel):
    filename: str
    yaml: str


@app.get("/api/detection-rules/{rule_id}/export", tags=["Detection Rules"])
def export_detection_rule(
    rule_id: UUID,
    user: Annotated[AuthenticatedUser, Depends(linked_account)],
    session: Annotated[Session, Depends(database_session)],
    response: Response,
    version: Annotated[int | None, Query(ge=1, le=2_147_483_647)] = None,
    revision: Annotated[int | None, Query(ge=1, le=2_147_483_647)] = None,
) -> RuleYAMLExport:
    action = "detection_rules.export.published" if version is not None else "detection_rules.export.draft"
    require_admin(session, user, action)
    rule = session.scalar(select(DetectionRule).where(DetectionRule.id == rule_id,
                                                     DetectionRule.organization_id == user.organization_id))
    if rule is None:
        raise HTTPException(status_code=404, detail="Detection rule not found")
    if version is None:
        if revision is not None and revision != rule.revision:
            raise HTTPException(status_code=409, detail="This rule changed. Refresh the rules before exporting.")
        definition = RuleDefinition.model_validate(rule, from_attributes=True)
        label = f"draft-v{rule.draft_version}"
    else:
        published = session.get(PublishedDetectionRule, (rule_id, version))
        if published is None:
            raise HTTPException(status_code=404, detail="Published rule version not found")
        definition = RuleDefinition.model_validate(published, from_attributes=True)
        label = f"published-v{published.version}"
    result = RuleYAMLExport(filename=f"persistguard-rule-{rule_id}-{label}.yaml", yaml=export_rule_yaml(definition))
    commit_audit_event(session, user, action, 200, target_id=rule_id)
    response.headers["Cache-Control"] = "no-store"
    return result


def save_rule_draft(
    data: RuleDefinition | RuleDraftDefinition,
    user: AuthenticatedUser,
    session: Session,
    action: str,
) -> RuleSummary:
    organization = session.scalar(
        select(Organization)
        .where(Organization.id == user.organization_id)
        .with_for_update()
    )
    if organization is None or organization.status != "active":
        raise HTTPException(status_code=403, detail="No active local account")
    count = session.scalar(
        select(func.count())
        .select_from(DetectionRule)
        .where(DetectionRule.organization_id == user.organization_id)
    )
    if count >= RULE_LIMIT:
        raise HTTPException(
            status_code=409, detail=f"This tenant already has {RULE_LIMIT} rules"
        )
    rule = DetectionRule(
        organization_id=user.organization_id,
        **data.model_dump(exclude={"samples"}),
    )
    if isinstance(data, RuleDraftDefinition) and data.samples is not None:
        rule.tested = bool(matched_sample_indices(rule, data.samples))
    session.add(rule)
    session.flush()
    result = summarize_rule(rule)
    commit_audit_event(session, user, action, 201, target_id=rule.id)
    return result


@app.post("/api/detection-rules", tags=["Detection Rules"], status_code=201)
def create_detection_rule(
    data: RuleDraftDefinition,
    user: Annotated[AuthenticatedUser, Depends(linked_account)],
    session: Annotated[Session, Depends(database_session)],
) -> RuleSummary:
    action = "detection_rules.create"
    require_admin(session, user, action)
    return save_rule_draft(data, user, session, action)


class RuleYAMLRequest(BaseModel):
    yaml: Annotated[str, StringConstraints(min_length=1, max_length=MAX_RULE_YAML_BYTES)]


def validated_rule_yaml(data: RuleYAMLRequest) -> RuleDefinition:
    try:
        return parse_rule_yaml(data.yaml)
    except RuleYAMLError as error:
        raise HTTPException(status_code=422, detail=str(error)) from error


@app.post("/api/detection-rules/import/validate", tags=["Detection Rules"])
def validate_detection_rule_yaml(
    data: RuleYAMLRequest,
    user: Annotated[AuthenticatedUser, Depends(linked_account)],
    session: Annotated[Session, Depends(database_session)],
) -> RuleDefinition:
    require_admin(session, user, "detection_rules.import.validate")
    return validated_rule_yaml(data)


@app.post("/api/detection-rules/import", tags=["Detection Rules"], status_code=201)
def import_detection_rule_yaml(
    data: RuleYAMLRequest,
    user: Annotated[AuthenticatedUser, Depends(linked_account)],
    session: Annotated[Session, Depends(database_session)],
) -> RuleSummary:
    action = "detection_rules.import"
    require_admin(session, user, action)
    return save_rule_draft(validated_rule_yaml(data), user, session, action)


@app.put("/api/detection-rules/{rule_id}", tags=["Detection Rules"])
def edit_detection_rule(
    rule_id: UUID, data: RuleEdit,
    user: Annotated[AuthenticatedUser, Depends(linked_account)],
    session: Annotated[Session, Depends(database_session)],
) -> RuleSummary:
    action = "detection_rules.edit"
    rule = rule_for_update(session, user, rule_id, data.revision, action)
    changes = data.model_dump(exclude={"revision", "samples"})
    changed = any(getattr(rule, key) != value for key, value in changes.items())
    previous_tested = rule.tested
    if changed:
        for key, value in changes.items():
            setattr(rule, key, value)
        rule.draft_version += 1
        rule.tested = False
    if data.samples is not None:
        rule.tested = bool(matched_sample_indices(rule, data.samples))
    if changed or rule.tested != previous_tested:
        rule.revision += 1
        result = summarize_rule(rule)
        commit_audit_event(session, user, action, 200, target_id=rule_id)
        return result
    return summarize_rule(rule)


@app.post("/api/detection-rules/test", tags=["Detection Rules"])
def preview_detection_rule(
    data: RuleDraftTest,
    user: Annotated[AuthenticatedUser, Depends(linked_account)],
    session: Annotated[Session, Depends(database_session)],
) -> RuleDraftTestResult:
    action = "detection_rules.test_draft"
    require_admin(session, user, action)
    result = RuleDraftTestResult(
        matched_indices=matched_sample_indices(data, data.samples)
    )
    commit_audit_event(session, user, action, 200)
    return result


@app.post("/api/detection-rules/{rule_id}/test", tags=["Detection Rules"])
def test_detection_rule(
    rule_id: UUID, data: RuleTest,
    user: Annotated[AuthenticatedUser, Depends(linked_account)],
    session: Annotated[Session, Depends(database_session)],
) -> RuleTestResult:
    action = "detection_rules.test"
    rule = rule_for_update(session, user, rule_id, data.revision, action)
    matches = matched_sample_indices(
        RuleDefinition.model_validate(rule, from_attributes=True), data.samples
    )
    rule.tested = rule.tested or bool(matches)
    result = RuleTestResult(rule=summarize_rule(rule), matched_indices=matches)
    commit_audit_event(session, user, action, 200, target_id=rule_id)
    return result


@app.put("/api/detection-rules/{rule_id}/activation", tags=["Detection Rules"])
def set_detection_rule_activation(
    rule_id: UUID, data: RuleActivation,
    user: Annotated[AuthenticatedUser, Depends(linked_account)],
    session: Annotated[Session, Depends(database_session)],
) -> RuleSummary:
    action = "detection_rules.publish" if data.enabled else "detection_rules.disable"
    rule = rule_for_update(session, user, rule_id, data.revision, action)
    if data.enabled and not rule.tested:
        raise HTTPException(status_code=409, detail="Test this version with a matching sample before enabling it")
    pending_draft = rule.published_version != rule.draft_version
    if data.enabled == rule.enabled and (not data.enabled or not pending_draft):
        return summarize_rule(rule)
    if data.enabled and pending_draft:
        definition = RuleDefinition.model_validate(rule, from_attributes=True)
        session.add(PublishedDetectionRule(rule_id=rule.id, version=rule.draft_version,
                                           published_at=datetime.now(UTC), **definition.model_dump()))
        rule.published_version = rule.draft_version
    rule.enabled = data.enabled
    rule.revision += 1
    result = summarize_rule(rule)
    commit_audit_event(session, user, action, 200, target_id=rule_id)
    return result


@app.delete("/api/detection-rules/{rule_id}", tags=["Detection Rules"], status_code=200)
def delete_detection_rule(
    rule_id: UUID,
    user: Annotated[AuthenticatedUser, Depends(linked_account)],
    session: Annotated[Session, Depends(database_session)],
    revision: Annotated[int, Query(ge=1, le=2_147_483_647)],
) -> dict[str, bool]:
    action = "detection_rules.delete"
    rule = rule_for_update(session, user, rule_id, revision, action)
    if rule.enabled:
        raise HTTPException(status_code=409, detail="Disable this rule before deleting it")
    session.delete(rule)
    session.flush()
    commit_audit_event(session, user, action, 200, target_id=rule_id)
    return {"deleted": True}


class RuleRollback(BaseModel):
    revision: int = Field(ge=1)
    version: int = Field(ge=1)


@app.post("/api/detection-rules/{rule_id}/rollback", tags=["Detection Rules"])
def rollback_detection_rule(
    rule_id: UUID, data: RuleRollback,
    user: Annotated[AuthenticatedUser, Depends(linked_account)],
    session: Annotated[Session, Depends(database_session)],
) -> RuleSummary:
    action = "detection_rules.rollback"
    rule = rule_for_update(session, user, rule_id, data.revision, action)
    if rule.published_version is None:
        raise HTTPException(status_code=409, detail="No published version to restore")
    if data.version == rule.published_version and rule.enabled:
        raise HTTPException(status_code=409, detail="This version is already active")
    previous = session.get(PublishedDetectionRule, (rule.id, data.version))
    if previous is None:
        raise HTTPException(status_code=404, detail="Published rule version not found")
    # Keep draft content and immutable published history intact. Only switch
    # the active published-version pointer; scan assessments read that pointer.
    rule.published_version = previous.version
    rule.enabled = True
    rule.revision += 1
    result = summarize_rule(rule)
    commit_audit_event(session, user, action, 200, target_id=rule_id)
    return result


def summarize_scan_job(job: ScanJob) -> ScanJobSummary:
    return ScanJobSummary(job.id, job.organization_id, job.endpoint_id, job.scan_type, job.status, job.created_at,
                          job.schedule_id)


@app.post("/api/endpoints/{endpoint_id}/scan-jobs", tags=["Scans"], status_code=201,
          responses={200: {"model": ScanJobSummary, "description": "Existing open scan job"}})
def queue_scan_job(
    endpoint_id: UUID,
    user: Annotated[AuthenticatedUser, Depends(linked_account)],
    session: Annotated[Session, Depends(database_session)],
    response: Response,
    request: ScanRequest | None = None,
) -> ScanJobSummary:
    if not user.organization_active or user.role not in {"admin", "analyst"}:
        commit_audit_event(session, user, "scan_jobs.queue", 403)
        raise HTTPException(status_code=403, detail="Scan scheduling requires an active admin or analyst account")

    response.headers["Cache-Control"] = "no-store"
    scan_type = request.scan_type if request else FULL_SCAN_TYPE
    try:
        endpoint = lock_scan_endpoint(session, user.organization_id, endpoint_id)
        if endpoint is None:
            raise HTTPException(status_code=404, detail="Endpoint not found")
        if not eligible_scan_endpoint(endpoint):
            raise HTTPException(status_code=409, detail="Scan requires an approved Windows endpoint")

        job = open_scan_job(session, user.organization_id, endpoint_id)
        if job is not None:
            if job.scan_type != scan_type:
                raise HTTPException(status_code=409, detail="This endpoint already has an unfinished scan of a different scope")
            response.status_code = 200
            return summarize_scan_job(job)

        job = ScanJob(organization_id=user.organization_id, endpoint_id=endpoint_id,
                      requested_by=user.user_id, scan_type=scan_type)
        session.add(job)
        session.flush()
        result = summarize_scan_job(job)
        commit_audit_event(session, user, "scan_jobs.queue", 201, target_id=job.id)
    except SQLAlchemyError as error:
        raise HTTPException(status_code=503, detail="Scan queue unavailable") from error
    return result


ScanJobStatus = Literal[
    "queued", "dispatched", "acknowledged", "running", "uploading", "analyzing", "completed", "partial", "failed", "canceled"
]


@app.get("/api/scan-jobs", tags=["Scans"])
def list_scan_jobs(
    user: Annotated[AuthenticatedUser, Depends(local_identity)],
    session: Annotated[Session, Depends(database_session)],
    response: Response,
    status: ScanJobStatus | None = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0, le=2_147_483_647)] = 0,
) -> list[ScanJobSummary]:
    statement = select(ScanJob).options(SCAN_JOB_SUMMARY_COLUMNS).where(ScanJob.organization_id == user.organization_id)
    if status is not None:
        statement = statement.where(ScanJob.status == status)
    statement = statement.order_by(ScanJob.created_at.desc(), ScanJob.id.desc()).limit(limit).offset(offset)
    response.headers["Cache-Control"] = "no-store"
    return [summarize_scan_job(job) for job in session.scalars(statement)]


@app.post("/api/scan-jobs/{job_id}/cancel", tags=["Scans"])
def cancel_scan_job(
    job_id: UUID,
    user: Annotated[AuthenticatedUser, Depends(linked_account)],
    session: Annotated[Session, Depends(database_session)],
    response: Response,
) -> ScanJobSummary:
    action = "scan_jobs.cancel"
    if not user.organization_active or user.role not in {"admin", "analyst"}:
        commit_audit_event(session, user, action, 403)
        raise HTTPException(status_code=403, detail="Scan cancellation requires an active admin or analyst account")

    scope = (ScanJob.id == job_id, ScanJob.organization_id == user.organization_id)
    response.headers["Cache-Control"] = "no-store"
    try:
        job = session.scalar(update(ScanJob).where(*scope, ScanJob.status == "queued")
                             .values(status="canceled", finished_at=func.statement_timestamp()).returning(ScanJob))
        if job is not None:
            result = summarize_scan_job(job)
            commit_audit_event(session, user, action, 200, target_id=job.id)
            return result

        job = session.scalar(select(ScanJob).where(*scope))
        if job is None:
            raise HTTPException(status_code=404, detail="Scan job not found")
        if job.status != "canceled":
            raise HTTPException(status_code=409, detail="Only queued scan jobs can be canceled")
        return summarize_scan_job(job)
    except SQLAlchemyError as error:
        raise HTTPException(status_code=503, detail="Scan queue unavailable") from error


@app.get("/api/scan-jobs/{job_id}", tags=["Scans"])
def get_scan_job(
    job_id: UUID,
    user: Annotated[AuthenticatedUser, Depends(local_identity)],
    session: Annotated[Session, Depends(database_session)],
    response: Response,
) -> ScanJobSummary:
    job = session.scalar(select(ScanJob).where(ScanJob.id == job_id, ScanJob.organization_id == user.organization_id))
    if job is None:
        raise HTTPException(status_code=404, detail="Scan job not found")
    response.headers["Cache-Control"] = "no-store"
    return summarize_scan_job(job)


def owned_scan_result(
    job_id: UUID,
    user: Annotated[AuthenticatedUser, Depends(local_identity)],
    session: Annotated[Session, Depends(database_session)],
    response: Response,
) -> ScanJob:
    job = session.scalar(select(ScanJob).where(ScanJob.id == job_id, ScanJob.organization_id == user.organization_id))
    if job is None or job.result is None:
        raise HTTPException(status_code=404, detail="Scan result not found")
    response.headers["Cache-Control"] = "no-store"
    return job


@app.get("/api/scan-jobs/{job_id}/result", tags=["Scans"])
def get_scan_result(job: Annotated[ScanJob, Depends(owned_scan_result)]) -> dict:
    return {"id": job.id, "status": job.status, "finished_at": job.finished_at, "inventory": job.result}


def assessment_settings(organization_id: UUID, session: Session) -> tuple[tuple[CustomRule, ...], frozenset[tuple[str, str]]]:
    rules = tuple(matching_rule(rule) for rule in session.scalars(select(PublishedDetectionRule).join(
        DetectionRule, (DetectionRule.id == PublishedDetectionRule.rule_id) &
        (DetectionRule.published_version == PublishedDetectionRule.version),
    ).where(DetectionRule.organization_id == organization_id, DetectionRule.enabled.is_(True))
      .order_by(PublishedDetectionRule.name, DetectionRule.id)))
    indicator_rows = session.execute(select(Indicator.kind, Indicator.value).where(
        Indicator.organization_id == organization_id,
    ))
    indicators = build_ioc_index((kind, value) for kind, value in indicator_rows)
    return rules, indicators


def scan_assessment(job: ScanJob, session: Session,
                    settings: tuple[tuple[CustomRule, ...], frozenset[tuple[str, str]]] | None = None) -> dict:
    baseline = None
    if job.finished_at is not None:
        baseline = session.execute(select(ScanJob.id, ScanJob.result).where(
            ScanJob.endpoint_id == job.endpoint_id,
            ScanJob.organization_id == job.organization_id,
            ScanJob.scan_type.in_((FULL_SCAN_TYPE, job.scan_type)),
            ScanJob.status.in_(("completed", "partial")),
            ScanJob.result.is_not(None),
            ScanJob.finished_at < job.finished_at,
        ).order_by(ScanJob.finished_at.desc(), ScanJob.id.desc()).limit(1)).one_or_none()

    rules, indicators = settings if settings is not None else assessment_settings(job.organization_id, session)
    return {"id": job.id, "scan_status": job.status, "baseline_job_id": baseline.id if baseline else None,
            **assess_scan_report(job.result, str(job.endpoint_id), baseline.result if baseline else None, rules, indicators,
                                 target_source=TARGETED_SCAN_SOURCES.get(job.scan_type))}


def finding_evidence(finding: dict, assessment: dict) -> dict:
    baseline = assessment["baseline_job_id"]
    return {**finding, "endpoint_id": assessment["endpoint_id"], "baseline_job_id": str(baseline) if baseline else None}


def finding_fingerprint(evidence: dict, source: str) -> str:
    payload = json.dumps({"source": source, "evidence": evidence}, sort_keys=True, separators=(",", ":"))
    return sha256(payload.encode("utf-8")).hexdigest()


def scored_findings(assessment: dict) -> Iterable[tuple[str, dict]]:
    for source, collector in assessment["collectors"].items():
        for finding in collector["assessments"]:
            if finding["score"] > 0:
                yield source, finding


@app.get("/api/scan-jobs/{job_id}/assessment", tags=["Scans"])
def get_scan_assessment(
    job: Annotated[ScanJob, Depends(owned_scan_result)],
    session: Annotated[Session, Depends(database_session)],
) -> dict:
    assessment = scan_assessment(job, session)
    for source, finding in scored_findings(assessment):
        finding["fingerprint"] = finding_fingerprint(finding_evidence(finding, assessment), source)
    return assessment


SEVERITIES = ("critical", "high", "medium", "low", "info")
FINDING_SOURCES = {"registry": "Registry", "scheduled_tasks": "Scheduled Tasks", "services": "Windows Services",
                   "startup_folders": "Startup Folders"}
FINDINGS_SCAN_BATCH = 5
FINDINGS_PAGE_SIZE = 25


@app.get("/api/findings", tags=["Scans"])
def list_findings(
    user: Annotated[AuthenticatedUser, Depends(local_identity)],
    session: Annotated[Session, Depends(database_session)],
    response: Response,
    query: Annotated[str, Query(max_length=250)] = "",
    severity: Literal["critical", "high", "medium", "low", "info"] | None = None,
    scan_offset: Annotated[int, Query(ge=0, le=2_147_483_640)] = 0,
    offset: Annotated[int, Query(ge=0, le=2_147_483_640)] = 0,
) -> dict:
    scope = ScanJob.organization_id == user.organization_id
    scans = list(session.execute(select(ScanJob, Endpoint.hostname).join(
        Endpoint, (Endpoint.id == ScanJob.endpoint_id) & (Endpoint.organization_id == ScanJob.organization_id),
    ).where(scope, ScanJob.result.is_not(None))
      .options(load_only(ScanJob.id, ScanJob.organization_id, ScanJob.endpoint_id, ScanJob.status, ScanJob.finished_at, ScanJob.created_at))
      .order_by(ScanJob.created_at.desc(), ScanJob.id.desc()).offset(scan_offset).limit(FINDINGS_SCAN_BATCH + 1)))
    batch = scans[:FINDINGS_SCAN_BATCH]
    counts = dict.fromkeys(SEVERITIES, 0)
    terms = query.casefold().split()
    matched = []
    if batch:
        settings = assessment_settings(user.organization_id, session)
        for job, hostname in batch:
            assessment = scan_assessment(job, session, settings)
            for source, finding in scored_findings(assessment):
                attack_id = finding.get("attack_technique", "")
                haystack = " ".join((finding["path"], hostname, str(job.id), FINDING_SOURCES[source], attack_id,
                                     *finding["reasons"])).casefold()
                if terms and not all(term in haystack for term in terms):
                    continue
                counts[finding["severity"]] += 1
                if severity is None or finding["severity"] == severity:
                    matched.append((job.id, job.created_at, hostname, source, finding_evidence(finding, assessment)))
            # Load one raw scan at a time. Finding rows retain only the assessment evidence.
            session.expire(job, ["result"])
    matched.sort(key=lambda row: row[4]["score"], reverse=True)
    response.headers["Cache-Control"] = "no-store"
    return {"can_manage": user.role in {"admin", "analyst"}, "counts": counts, "scan_count": len(batch),
            "has_older_scans": len(scans) > FINDINGS_SCAN_BATCH, "scan_batch_size": FINDINGS_SCAN_BATCH,
            "page_size": FINDINGS_PAGE_SIZE, "total": len(matched),
            "findings": [{**evidence, "scan_job_id": job_id, "scan_created_at": created, "hostname": hostname,
                          "source": source, "fingerprint": finding_fingerprint(evidence, source)}
                         for job_id, created, hostname, source, evidence in matched[offset:offset + FINDINGS_PAGE_SIZE]]}


class CaseFindingLink(BaseModel):
    scan_job_id: UUID
    source: Source
    artifact_index: Annotated[int, Field(ge=0, le=2_147_483_647, strict=True)]
    fingerprint: Annotated[str, StringConstraints(pattern=r"^[a-f0-9]{64}$")]


@dataclass(frozen=True)
class CaseFindingSummary:
    id: UUID
    scan_job_id: UUID
    source: Source
    artifact_index: int
    evidence: dict
    attached_at: datetime


def summarize_case_finding(row: CaseFinding) -> CaseFindingSummary:
    return CaseFindingSummary(row.id, row.scan_job_id, row.source, row.artifact_index, row.evidence, row.attached_at)


def owned_case_id(case_id: UUID, user: AuthenticatedUser, session: Session) -> UUID:
    owned = session.scalar(select(CaseRecord.id).where(CaseRecord.id == case_id,
                                                       CaseRecord.organization_id == user.organization_id))
    if owned is None:
        raise HTTPException(status_code=404, detail="Case not found")
    return owned


@app.get("/api/workspace/cases/{case_id}/findings", tags=["Workspace"])
def list_case_findings(
    case_id: UUID,
    user: Annotated[AuthenticatedUser, Depends(local_identity)],
    session: Annotated[Session, Depends(database_session)],
    response: Response,
    offset: Annotated[int, Query(ge=0, le=2_147_483_647)] = 0,
) -> list[CaseFindingSummary]:
    owned = owned_case_id(case_id, user, session)
    statement = select(CaseFinding).where(CaseFinding.case_id == owned, CaseFinding.organization_id == user.organization_id)
    response.headers["Cache-Control"] = "no-store"
    return [summarize_case_finding(row) for row in session.scalars(
        statement.order_by(CaseFinding.attached_at.desc(), CaseFinding.id.desc()).offset(offset).limit(WORKSPACE_PAGE_SIZE))]


@app.post("/api/workspace/cases/{case_id}/findings", tags=["Workspace"], status_code=201,
          responses={200: {"model": CaseFindingSummary, "description": "Existing evidence link"}})
def attach_case_finding(
    case_id: UUID, data: CaseFindingLink,
    user: Annotated[AuthenticatedUser, Depends(linked_account)],
    session: Annotated[Session, Depends(database_session)],
    response: Response,
) -> CaseFindingSummary:
    action = "cases.findings.attach"
    authorize_workspace_write(session, user, action)
    owned_case_id(case_id, user, session)
    scope = select(CaseFinding).where(CaseFinding.organization_id == user.organization_id, CaseFinding.case_id == case_id,
                                      CaseFinding.scan_job_id == data.scan_job_id, CaseFinding.source == data.source,
                                      CaseFinding.artifact_index == data.artifact_index)
    response.headers["Cache-Control"] = "no-store"

    existing = session.scalar(scope)
    if existing is None:
        # The submitted index locates evidence in the server assessment. The browser supplies no evidence values.
        job = owned_scan_result(data.scan_job_id, user, session, response)
        assessment = scan_assessment(job, session)
        findings = assessment["collectors"].get(data.source, {}).get("assessments", [])
        row = next((item for item in findings if item["artifact_index"] == data.artifact_index and item["score"] > 0), None)
        if row is None:
            raise HTTPException(status_code=404, detail="Scored finding not found. Refresh the scan assessment.")
        evidence = finding_evidence(row, assessment)
        if finding_fingerprint(evidence, data.source) != data.fingerprint:
            raise HTTPException(status_code=409, detail="This finding changed. Refresh the scan assessment before attaching it.")
        statement = pg_insert(CaseFinding).values(
            organization_id=user.organization_id, case_id=case_id, scan_job_id=job.id,
            source=data.source, artifact_index=data.artifact_index, evidence=evidence,
        ).on_conflict_do_nothing(constraint="uq_case_findings_artifact").returning(CaseFinding)
        linked = session.scalar(statement)
        if linked is not None:
            result = summarize_case_finding(linked)
            commit_audit_event(session, user, action, 201, target_id=case_id)
            return result
        existing = session.scalars(scope).one()

    if finding_fingerprint(existing.evidence, existing.source) != data.fingerprint:
        raise HTTPException(status_code=409, detail="This case already contains an earlier snapshot of the finding.")
    response.status_code = 200
    return summarize_case_finding(existing)
