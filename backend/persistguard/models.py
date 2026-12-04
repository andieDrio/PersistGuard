from datetime import date, datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    CheckConstraint,
    Date,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    LargeBinary,
    SmallInteger,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship
from sqlalchemy.sql.expression import ColumnElement


class TenantCodeExpression(ColumnElement[str]):
    type = Text()
    inherit_cache = True


@compiles(TenantCodeExpression, "postgresql")
def _compile_tenant_code_postgresql(element, compiler, **kwargs):
    return "('PG-' || lpad(nextval('persistguard_tenant_code_seq')::text, 6, '0'))"


@compiles(TenantCodeExpression, "sqlite")
def _compile_tenant_code_sqlite(element, compiler, **kwargs):
    return "'PG-000001'"


class Base(DeclarativeBase):
    pass


class Organization(Base):
    __tablename__ = "organizations"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    name: Mapped[str] = mapped_column(Text)
    tenant_code: Mapped[str] = mapped_column(Text, server_default=TenantCodeExpression())
    agent_capacity: Mapped[int] = mapped_column(Integer, server_default="100")
    expires_at: Mapped[date | None] = mapped_column(Date)
    category: Mapped[str] = mapped_column(Text, server_default="private")
    status: Mapped[str] = mapped_column(Text, server_default="active")
    suppression_enabled: Mapped[bool] = mapped_column(server_default="true")
    suppression_hours: Mapped[int] = mapped_column(server_default="24")
    suppression_revision: Mapped[int] = mapped_column(server_default="1")
    __table_args__ = (
        CheckConstraint("suppression_hours BETWEEN 1 AND 72 AND suppression_revision > 0", name="ck_org_suppression"),
        CheckConstraint("agent_capacity BETWEEN 1 AND 100000", name="ck_org_agent_capacity"),
        UniqueConstraint("tenant_code", name="uq_organizations_tenant_code"),
    )
    revision: Mapped[int] = mapped_column(server_default="1")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class User(Base):
    __tablename__ = "users"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column(ForeignKey("organizations.id"))
    email: Mapped[str] = mapped_column(Text)
    role: Mapped[str] = mapped_column(Text)
    platform_admin: Mapped[bool] = mapped_column(server_default="false")
    is_active: Mapped[bool] = mapped_column(server_default="true")
    auth_changed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    display_name: Mapped[str | None] = mapped_column(Text)
    activity_timezone: Mapped[str] = mapped_column(Text, server_default="Asia/Manila")
    notifications_enabled: Mapped[bool] = mapped_column(server_default="true")
    notifications_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    profile_revision: Mapped[int] = mapped_column(server_default="1")
    identity_issuer: Mapped[str | None] = mapped_column(Text(collation="C"))
    identity_subject: Mapped[str | None] = mapped_column(Text(collation="C"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    organization: Mapped[Organization] = relationship()

    __table_args__ = (
        CheckConstraint("role IN ('admin', 'analyst', 'viewer')", name="ck_users_role"),
        CheckConstraint("NOT platform_admin OR role = 'admin'", name="ck_users_platform_admin"),
        CheckConstraint(
            "(identity_issuer IS NULL) = (identity_subject IS NULL)", name="ck_users_identity_pair"
        ),
        UniqueConstraint("identity_issuer", "identity_subject", name="uq_users_identity"),
        UniqueConstraint("id", "organization_id", name="uq_users_id_org"),
        Index("uq_users_org_email", organization_id, func.lower(email), unique=True),
    )


class Endpoint(Base):
    __tablename__ = "endpoints"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column(ForeignKey("organizations.id"))
    hostname: Mapped[str] = mapped_column(Text)
    os_family: Mapped[str] = mapped_column(Text)
    os_version: Mapped[str | None] = mapped_column(Text)
    agent_version: Mapped[str | None] = mapped_column(Text)
    device_public_key: Mapped[bytes | None] = mapped_column(LargeBinary)
    status: Mapped[str] = mapped_column(Text, server_default="pending")
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    ip_addresses: Mapped[list] = mapped_column(JSONB, server_default="[]")
    mac_addresses: Mapped[list] = mapped_column(JSONB, server_default="[]")
    network_reported_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    group_id: Mapped[UUID | None] = mapped_column()
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    organization: Mapped[Organization] = relationship()

    __table_args__ = (
        ForeignKeyConstraint(["group_id", "organization_id"], ["tenant_groups.id", "tenant_groups.organization_id"],
                             name="fk_endpoints_group_tenant"),
        UniqueConstraint("id", "organization_id", name="uq_endpoints_id_org"),
        UniqueConstraint("organization_id", "device_public_key", name="uq_endpoints_org_device_key"),
        Index("ix_endpoints_organization_id", "organization_id"),
    )


class TenantGroup(Base):
    __tablename__ = "tenant_groups"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"))
    name: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (
        UniqueConstraint("id", "organization_id", name="uq_tenant_groups_id_org"),
        CheckConstraint("length(trim(name)) BETWEEN 1 AND 100", name="ck_tenant_groups_name"),
        Index("ix_tenant_groups_org", "organization_id"),
        Index("uq_tenant_groups_org_name", "organization_id", func.lower(name), unique=True),
    )


class DetectionRule(Base):
    __tablename__ = "detection_rules"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column(ForeignKey("organizations.id"))
    name: Mapped[str] = mapped_column(Text)
    source: Mapped[str] = mapped_column(Text)
    field: Mapped[str] = mapped_column(Text)
    pattern: Mapped[str] = mapped_column(Text)
    score: Mapped[int] = mapped_column(SmallInteger)
    revision: Mapped[int] = mapped_column(server_default="1")
    draft_version: Mapped[int] = mapped_column(server_default="1")
    published_version: Mapped[int | None] = mapped_column()
    tested: Mapped[bool] = mapped_column(server_default="false")
    enabled: Mapped[bool] = mapped_column(server_default="false")

    __table_args__ = (
        CheckConstraint("source IN ('registry', 'scheduled_tasks', 'services', 'startup_folders')", name="ck_detection_rules_source"),
        CheckConstraint("field IN ('path', 'command')", name="ck_detection_rules_field"),
        CheckConstraint("score BETWEEN 1 AND 100", name="ck_detection_rules_score"),
        CheckConstraint("NOT enabled OR published_version IS NOT NULL", name="ck_detection_rules_published"),
        Index("ix_detection_rules_org", "organization_id"),
    )


class PublishedDetectionRule(Base):
    __tablename__ = "published_detection_rules"

    rule_id: Mapped[UUID] = mapped_column(ForeignKey("detection_rules.id", ondelete="CASCADE"), primary_key=True)
    version: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(Text)
    source: Mapped[str] = mapped_column(Text)
    field: Mapped[str] = mapped_column(Text)
    pattern: Mapped[str] = mapped_column(Text)
    score: Mapped[int] = mapped_column(SmallInteger)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class CaseRecord(Base):
    __tablename__ = "cases"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column(ForeignKey("organizations.id"))
    title: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(Text, server_default="new")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (
        CheckConstraint("status IN ('new', 'in_progress', 'resolved')", name="ck_cases_status"),
        UniqueConstraint("id", "organization_id", name="uq_cases_id_org"),
        Index("ix_cases_org_created", "organization_id", "created_at", "id"),
    )


class Indicator(Base):
    __tablename__ = "indicators"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column(ForeignKey("organizations.id"))
    kind: Mapped[str] = mapped_column(Text)
    value: Mapped[str] = mapped_column(Text)
    is_blocklisted: Mapped[bool] = mapped_column(server_default="false")
    revision: Mapped[int] = mapped_column(server_default="1")
    comment: Mapped[str] = mapped_column(Text, server_default="")
    severity: Mapped[str] = mapped_column(Text, server_default="medium")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (
        CheckConstraint("kind IN ('ip', 'domain', 'sha256', 'url')", name="ck_indicators_kind"),
        CheckConstraint("severity IN ('critical','high','medium','low','info')", name="ck_indicators_severity"),
        UniqueConstraint("organization_id", "kind", "value", name="uq_indicators_org_kind_value"),
        Index("ix_indicators_org_created", "organization_id", "created_at", "id"),
    )


class CoverageValidation(Base):
    __tablename__ = "coverage_validations"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column(ForeignKey("organizations.id"))
    use_case_id: Mapped[str] = mapped_column(Text)
    result: Mapped[str] = mapped_column(Text)
    tested_on: Mapped[date] = mapped_column()
    reference: Mapped[str] = mapped_column(Text)
    recorded_by: Mapped[UUID] = mapped_column()
    recorded_role: Mapped[str] = mapped_column(Text)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (
        CheckConstraint("result IN ('passed', 'failed', 'inconclusive')", name="ck_coverage_validations_result"),
        CheckConstraint("recorded_role IN ('admin', 'analyst')", name="ck_coverage_validations_role"),
        UniqueConstraint("organization_id", "use_case_id", "tested_on", "result", "reference", name="uq_coverage_validation_test"),
        Index("ix_coverage_validations_scope_date", "organization_id", "use_case_id", "tested_on", "recorded_at", "id"),
    )


class AuditEvent(Base):
    __tablename__ = "audit_events"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    # Keep historical identifiers even if the account or organization is deleted.
    organization_id: Mapped[UUID] = mapped_column()
    actor_id: Mapped[UUID] = mapped_column()
    target_id: Mapped[UUID | None] = mapped_column()
    action: Mapped[str] = mapped_column(Text)
    status_code: Mapped[int] = mapped_column(SmallInteger)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (
        CheckConstraint("status_code BETWEEN 100 AND 599", name="ck_audit_events_status_code"),
        Index("ix_audit_events_org_time", "organization_id", "occurred_at"),
    )


class EnrollmentToken(Base):
    __tablename__ = "enrollment_tokens"

    token_hash: Mapped[bytes] = mapped_column(LargeBinary, primary_key=True)
    organization_id: Mapped[UUID] = mapped_column(ForeignKey("organizations.id"))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.statement_timestamp()
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    __table_args__ = (
        CheckConstraint("octet_length(token_hash) = 32", name="ck_enrollment_tokens_hash_length"),
        CheckConstraint("expires_at > created_at", name="ck_enrollment_tokens_expiry"),
        Index("ix_enrollment_tokens_organization_id", "organization_id"),
    )


class AgentCredential(Base):
    __tablename__ = "agent_credentials"

    certificate_serial: Mapped[str] = mapped_column(Text, primary_key=True)
    endpoint_id: Mapped[UUID] = mapped_column(ForeignKey("endpoints.id"), index=True)
    certificate_pem: Mapped[str] = mapped_column(Text)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    superseded_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    replaces_serial: Mapped[str | None] = mapped_column(
        Text, ForeignKey("agent_credentials.certificate_serial", name="fk_agent_credentials_predecessor")
    )

    __table_args__ = (
        UniqueConstraint("replaces_serial", name="uq_agent_credentials_replaces_serial"),
        Index(
            "uq_agent_credentials_current_endpoint",
            endpoint_id,
            unique=True,
            postgresql_where=revoked_at.is_(None) & superseded_at.is_(None),
        ),
    )


class ScanSchedule(Base):
    __tablename__ = "scan_schedules"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column()
    endpoint_id: Mapped[UUID] = mapped_column()
    requested_by: Mapped[UUID] = mapped_column()
    scan_type: Mapped[str] = mapped_column(Text)
    frequency: Mapped[str] = mapped_column(Text)
    enabled: Mapped[bool] = mapped_column(server_default="true")
    next_run_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_outcome: Mapped[str | None] = mapped_column(Text)

    __table_args__ = (
        ForeignKeyConstraint(["endpoint_id", "organization_id"], ["endpoints.id", "endpoints.organization_id"]),
        UniqueConstraint("id", "organization_id", name="uq_scan_schedules_id_org"),
        UniqueConstraint("organization_id", "endpoint_id", "scan_type", name="uq_scan_schedules_endpoint_scope"),
        CheckConstraint("scan_type IN ('persistence_full_scan', 'persistence_registry_scan', "
                        "'persistence_scheduled_tasks_scan', 'persistence_services_scan')", name="ck_scan_schedules_type"),
        CheckConstraint("frequency IN ('daily', 'weekly')", name="ck_scan_schedules_frequency"),
        CheckConstraint("last_outcome IN ('queued', 'skipped_busy', 'paused_endpoint', 'paused_owner')",
                        name="ck_scan_schedules_outcome"),
        Index("ix_scan_schedules_due", next_run_at, id, postgresql_where=enabled.is_(True)),
    )


class ScanJob(Base):
    __tablename__ = "scan_jobs"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column()
    endpoint_id: Mapped[UUID] = mapped_column()
    requested_by: Mapped[UUID] = mapped_column()
    schedule_id: Mapped[UUID | None] = mapped_column()
    scan_type: Mapped[str] = mapped_column(Text)
    result: Mapped[dict | None] = mapped_column(JSONB(none_as_null=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    status: Mapped[str] = mapped_column(Text, server_default="queued")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (
        ForeignKeyConstraint(["endpoint_id", "organization_id"], ["endpoints.id", "endpoints.organization_id"]),
        ForeignKeyConstraint(["schedule_id", "organization_id"], ["scan_schedules.id", "scan_schedules.organization_id"],
                             name="fk_scan_jobs_schedule_org"),
        UniqueConstraint("id", "organization_id", name="uq_scan_jobs_id_org"),
        CheckConstraint("scan_type IN ('persistence_full_scan', 'persistence_registry_scan', "
                        "'persistence_scheduled_tasks_scan', 'persistence_services_scan')", name="ck_scan_jobs_type"),
        CheckConstraint(
            "status IN ('queued', 'dispatched', 'acknowledged', 'running', 'uploading', 'analyzing', "
            "'completed', 'partial', 'failed', 'canceled')", name="ck_scan_jobs_status",
        ),
        Index(
            "uq_scan_jobs_open_endpoint", endpoint_id, unique=True,
            postgresql_where=status.not_in(("completed", "partial", "failed", "canceled")),
        ),
        Index("ix_scan_jobs_org_created", organization_id, created_at, id),
    )


class ScanScheduleRun(Base):
    __tablename__ = "scan_schedule_runs"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column()
    schedule_id: Mapped[UUID] = mapped_column()
    job_id: Mapped[UUID | None] = mapped_column()
    scheduled_for: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    attempted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    outcome: Mapped[str] = mapped_column(Text)

    __table_args__ = (
        ForeignKeyConstraint(["schedule_id", "organization_id"], ["scan_schedules.id", "scan_schedules.organization_id"]),
        ForeignKeyConstraint(["job_id", "organization_id"], ["scan_jobs.id", "scan_jobs.organization_id"]),
        UniqueConstraint("job_id", name="uq_scan_schedule_runs_job"),
        CheckConstraint("outcome IN ('queued', 'skipped_busy', 'paused_endpoint', 'paused_owner') "
                        "AND (outcome = 'queued') = (job_id IS NOT NULL)", name="ck_scan_schedule_runs_outcome"),
        Index("ix_scan_schedule_runs_history", schedule_id, attempted_at, id),
    )


class CaseFinding(Base):
    __tablename__ = "case_findings"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column()
    case_id: Mapped[UUID] = mapped_column()
    scan_job_id: Mapped[UUID] = mapped_column()
    source: Mapped[str] = mapped_column(Text)
    artifact_index: Mapped[int] = mapped_column()
    evidence: Mapped[dict] = mapped_column(JSONB)
    attached_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (
        ForeignKeyConstraint(["case_id", "organization_id"], ["cases.id", "cases.organization_id"]),
        ForeignKeyConstraint(["scan_job_id", "organization_id"], ["scan_jobs.id", "scan_jobs.organization_id"]),
        UniqueConstraint("case_id", "scan_job_id", "source", "artifact_index", name="uq_case_findings_artifact"),
        CheckConstraint("source IN ('registry', 'scheduled_tasks', 'services', 'startup_folders') AND artifact_index >= 0",
                        name="ck_case_findings_artifact"),
        Index("ix_case_findings_case_attached", "case_id", "attached_at", "id"),
        Index("ix_case_findings_scan_job", "scan_job_id"),
    )


class VirusTotalIntegration(Base):
    __tablename__ = "virustotal_integrations"

    organization_id: Mapped[UUID] = mapped_column(ForeignKey("organizations.id"), primary_key=True)
    encrypted_key: Mapped[bytes | None] = mapped_column(LargeBinary)
    credential_hash: Mapped[str | None] = mapped_column(Text)
    enabled: Mapped[bool] = mapped_column(server_default="false")
    revision: Mapped[int] = mapped_column(server_default="0")
    last_test_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_test_status: Mapped[str | None] = mapped_column(Text)

    __table_args__ = (
        CheckConstraint("revision >= 0 AND (encrypted_key IS NULL) = (credential_hash IS NULL) "
                        "AND (NOT enabled OR encrypted_key IS NOT NULL)", name="ck_vt_integration_config"),
    )


class VirusTotalCache(Base):
    __tablename__ = "virustotal_cache"

    organization_id: Mapped[UUID] = mapped_column(ForeignKey("organizations.id"), primary_key=True)
    sha256: Mapped[str] = mapped_column(Text, primary_key=True)
    status: Mapped[str] = mapped_column(Text)
    report: Mapped[dict | None] = mapped_column(JSONB(none_as_null=True))
    checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))

    __table_args__ = (
        CheckConstraint("sha256 ~ '^[0-9a-f]{64}$' AND status IN ('found', 'not_found') "
                        "AND (status = 'found') = (report IS NOT NULL) AND expires_at > checked_at", name="ck_vt_cache_result"),
    )


class VirusTotalQuota(Base):
    __tablename__ = "virustotal_quotas"

    # Internal shared quota state, never returned to a tenant API.
    credential_hash: Mapped[str] = mapped_column(Text, primary_key=True)
    next_request_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class CustomAPIIntegration(Base):
    __tablename__ = "custom_api_integrations"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column(ForeignKey("organizations.id"))
    platform_name: Mapped[str] = mapped_column(Text)
    encrypted_key: Mapped[bytes] = mapped_column(LargeBinary)
    revision: Mapped[int] = mapped_column(server_default="1")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (
        Index("uq_custom_api_platform", organization_id, func.lower(platform_name), unique=True),
        CheckConstraint("revision > 0", name="ck_custom_api_revision"),
    )


class AlertEvaluation(Base):
    __tablename__ = "alert_evaluations"
    scan_job_id: Mapped[UUID] = mapped_column(primary_key=True)
    organization_id: Mapped[UUID] = mapped_column()
    evaluated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    finding_count: Mapped[int] = mapped_column()
    suppressed_alert_id: Mapped[UUID | None] = mapped_column()
    suppressed_evidence: Mapped[dict | None] = mapped_column(JSONB(none_as_null=True))
    __table_args__ = (
        ForeignKeyConstraint(["scan_job_id","organization_id"],["scan_jobs.id","scan_jobs.organization_id"]),
        CheckConstraint("finding_count >= 0",name="ck_alert_evaluation_count"),
        CheckConstraint("(suppressed_alert_id IS NULL) = (suppressed_evidence IS NULL)", name="ck_suppressed_evidence"),
        Index("ix_alert_evaluation_suppressed", "organization_id", "suppressed_alert_id"),
    )


class DetectionAlert(Base):
    __tablename__ = "detection_alerts"
    id: Mapped[UUID] = mapped_column(primary_key=True,default=uuid4)
    organization_id: Mapped[UUID] = mapped_column()
    scan_job_id: Mapped[UUID] = mapped_column()
    endpoint_id: Mapped[UUID] = mapped_column()
    hostname: Mapped[str] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(Text)
    score: Mapped[int] = mapped_column()
    finding_count: Mapped[int] = mapped_column()
    evidence: Mapped[dict] = mapped_column(JSONB)
    attack_techniques: Mapped[list[str]] = mapped_column(JSONB, server_default=text("\x27[]\x27::jsonb"))
    assigned_to_id: Mapped[UUID | None] = mapped_column()
    suppression_fingerprint: Mapped[str | None] = mapped_column(Text)
    status: Mapped[str] = mapped_column(Text,server_default="new")
    resolution_comment: Mapped[str | None] = mapped_column(Text)
    resolved_by: Mapped[UUID | None] = mapped_column()
    resolved_by_name: Mapped[str | None] = mapped_column(Text)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revision: Mapped[int] = mapped_column(server_default="1")
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True),server_default=func.now())
    __table_args__ = (
        ForeignKeyConstraint(["scan_job_id","organization_id"],["scan_jobs.id","scan_jobs.organization_id"]),
        ForeignKeyConstraint(["endpoint_id","organization_id"],["endpoints.id","endpoints.organization_id"]),
        ForeignKeyConstraint(["assigned_to_id", "organization_id"], ["users.id", "users.organization_id"], name="fk_detection_alerts_assignee_org"),
        UniqueConstraint("id", "organization_id", name="uq_detection_alerts_id_org"),
        UniqueConstraint("scan_job_id",name="uq_detection_alert_scan"),
        CheckConstraint("status IN ('new','in_progress','resolved')",name="ck_detection_alert_status"),
        CheckConstraint("severity IN ('critical','high','medium','low','info')",name="ck_detection_alert_severity"),
        CheckConstraint("score > 0 AND score <= 100 AND finding_count > 0 AND revision > 0",name="ck_detection_alert_values"),
        CheckConstraint("(status = 'resolved' AND ((resolution_comment IS NULL AND resolved_by IS NULL AND resolved_by_name IS NULL AND resolved_at IS NULL) OR (resolution_comment IS NOT NULL AND resolved_by IS NOT NULL AND resolved_by_name IS NOT NULL AND resolved_at IS NOT NULL))) OR (status <> 'resolved' AND resolution_comment IS NULL AND resolved_by IS NULL AND resolved_by_name IS NULL AND resolved_at IS NULL)",name="ck_detection_alert_resolution_metadata"),
        Index("ix_alert_suppression_lookup","organization_id","endpoint_id","created_at"),
        Index("ix_detection_alert_org_created","organization_id","created_at","id"),
    )



class AlertActivityEvent(Base):
    __tablename__ = "alert_activity_events"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column()
    alert_id: Mapped[UUID] = mapped_column()
    actor_id: Mapped[UUID] = mapped_column()
    event_type: Mapped[str] = mapped_column(Text)
    previous_assignee_id: Mapped[UUID | None] = mapped_column()
    assignee_id: Mapped[UUID | None] = mapped_column()
    previous_status: Mapped[str | None] = mapped_column(Text)
    new_status: Mapped[str | None] = mapped_column(Text)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (
        ForeignKeyConstraint(
            ["alert_id", "organization_id"],
            ["detection_alerts.id", "detection_alerts.organization_id"],
            name="fk_alert_activity_alert_org",
        ),
        ForeignKeyConstraint(
            ["previous_assignee_id", "organization_id"],
            ["users.id", "users.organization_id"],
            name="fk_alert_activity_previous_assignee_org",
        ),
        ForeignKeyConstraint(
            ["assignee_id", "organization_id"],
            ["users.id", "users.organization_id"],
            name="fk_alert_activity_assignee_org",
        ),
        CheckConstraint("event_type IN ('generated', 'assigned', 'triaged')", name="ck_alert_activity_event_type"),
        CheckConstraint(
            "previous_status IS NULL OR previous_status IN ('new', 'in_progress', 'resolved')",
            name="ck_alert_activity_previous_status",
        ),
        CheckConstraint(
            "new_status IS NULL OR new_status IN ('new', 'in_progress', 'resolved')",
            name="ck_alert_activity_new_status",
        ),
        Index("ix_alert_activity_org_alert_time", "organization_id", "alert_id", "occurred_at", "id"),
    )
