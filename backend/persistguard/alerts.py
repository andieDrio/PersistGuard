"""Automatic, immutable detection snapshots with tenant-scoped triage."""
import asyncio
import logging
import os
import re
from contextlib import asynccontextmanager
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import Text, and_, cast, func, or_, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, aliased, defer

from persistguard.alert_suppression import eligible, fingerprint
from persistguard.audit import commit_audit_event
from persistguard.auth import (
    AuthenticatedUser,
    database_session,
    identity_engine,
    linked_account,
    local_identity,
)
from persistguard.database import database_lifecycle
from persistguard.ioc_matching import build_ioc_index
from persistguard.models import (
    AlertActivityEvent,
    AlertEvaluation,
    AuditEvent,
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
from persistguard.readiness import (
    Readiness,
    start_supervised_worker,
    worker_health,
)
from persistguard.scan_schedules import scheduler_lifespan

logger = logging.getLogger(__name__)
router = APIRouter(tags=['Alerts'])
DB = Annotated[Session, Depends(database_session)]
Reader = Annotated[AuthenticatedUser, Depends(local_identity)]
Actor = Annotated[AuthenticatedUser, Depends(linked_account)]


def format_alert_id(sequence: int) -> str:
    if sequence < 1:
        raise ValueError("Alert sequence must be positive.")
    return f"AID-{sequence:02d}"


def parse_alert_id_sequence(value: str | None) -> int | None:
    if value is None:
        return None
    match = re.fullmatch(r"AID-(\d{2,})", value.strip(), re.IGNORECASE)
    if match is None:
        raise ValueError("Alert ID must use the AID-01 format.")
    sequence = int(match.group(1))
    if sequence < 1:
        raise ValueError("Alert ID sequence must be positive.")
    return sequence

AlertStatus = Literal['new','in_progress','resolved']
Severity = Literal['critical','high','medium','low','info']


def process_alerts(engine, limit=20):
    # Each worker locks one terminal scan, then commits its evaluation + alert in
    # the same transaction. Empty receipts also prevent repeated evaluation.
    from persistguard.api import (
        finding_evidence,
        matching_rule,
        scan_assessment,
        scored_findings,
    )
    for _ in range(limit):
        with Session(engine) as session, session.begin():
            job = session.scalar(select(ScanJob).join(Organization, Organization.id == ScanJob.organization_id)
                .where(Organization.status == 'active', ScanJob.status.in_(('completed','partial')),
                    ScanJob.result.is_not(None), ScanJob.finished_at.is_not(None),
                    ~select(AlertEvaluation.scan_job_id).where(AlertEvaluation.scan_job_id == ScanJob.id).exists())
                .order_by(ScanJob.finished_at,ScanJob.id).limit(1).with_for_update(of=ScanJob,skip_locked=True))
            if job is None:
                return
            # The candidate query's READ COMMITTED snapshot can predate a
            # concurrent worker's commit even after this row lock is acquired.
            # Recheck with a fresh statement snapshot while holding the lock.
            if session.get(AlertEvaluation, job.id) is not None:
                continue
            # Serialize decisions and policy edits within the tenant. Recheck active state.
            organization = session.scalar(select(Organization).where(
                Organization.id == job.organization_id).with_for_update())
            if organization.status != 'active':
                continue
            published = list(session.scalars(select(PublishedDetectionRule).join(DetectionRule,
                (DetectionRule.id == PublishedDetectionRule.rule_id) & (DetectionRule.published_version == PublishedDetectionRule.version))
                .where(DetectionRule.organization_id == job.organization_id,DetectionRule.enabled.is_(True))
                .order_by(DetectionRule.id)))
            indicators = build_ioc_index(session.execute(select(Indicator.kind,Indicator.value).where(Indicator.organization_id == job.organization_id)))
            assessment = scan_assessment(job,session,(tuple(matching_rule(row) for row in published),indicators))
            findings = [{'source':source, **finding_evidence(finding,assessment)} for source,finding in scored_findings(assessment)]
            receipt = AlertEvaluation(scan_job_id=job.id,organization_id=job.organization_id,finding_count=len(findings))
            session.add(receipt)
            if not findings:
                continue
            maximum = max(findings,key=lambda row:row['score'])
            hostname = session.scalar(select(Endpoint.hostname).where(Endpoint.id == job.endpoint_id,Endpoint.organization_id == job.organization_id))
            techniques = sorted({finding['attack_technique'] for finding in findings if finding.get('attack_technique')})
            alert = DetectionAlert(organization_id=job.organization_id,scan_job_id=job.id,endpoint_id=job.endpoint_id,
                hostname=hostname,severity=maximum['severity'],score=maximum['score'],finding_count=len(findings),
                attack_techniques=techniques,detected_at=job.finished_at,
                evidence={'schema_version':1,'findings':findings,'scan_status':job.status,
                    'collectors':{source:{'status':collector['status'],'error':collector.get('error')} for source,collector in assessment['collectors'].items()},
                    'rules':[{'id':str(row.rule_id),'version':row.version,'name':row.name,'source':row.source,'field':row.field,
                              'pattern':row.pattern,'score':row.score} for row in published]})
            alert.suppression_fingerprint = fingerprint(alert.evidence)
            if organization.suppression_enabled and alert.severity != 'critical':
                previous = session.scalar(select(DetectionAlert).where(
                    DetectionAlert.organization_id == job.organization_id,
                    DetectionAlert.endpoint_id == job.endpoint_id
                ).order_by(DetectionAlert.created_at.desc(), DetectionAlert.id.desc())
                 .limit(1).with_for_update())
                now = session.scalar(select(func.clock_timestamp()))
                if eligible(previous, alert.suppression_fingerprint, alert.severity, now, organization.suppression_hours):
                    receipt.suppressed_alert_id = previous.id
                    receipt.suppressed_evidence = alert.evidence
                    session.add(AuditEvent(organization_id=job.organization_id,actor_id=UUID(int=0),
                        action='alerts.suppressed',status_code=200,target_id=job.id))
                    continue
            # Use decision time rather than transaction start (which can precede lock acquisition).
            alert.created_at = session.scalar(select(func.clock_timestamp()))
            session.add(alert)
            session.flush()
            session.add(AuditEvent(organization_id=job.organization_id,actor_id=UUID(int=0),action='alerts.generated',status_code=201,target_id=alert.id))
            session.add(AlertActivityEvent(organization_id=job.organization_id, alert_id=alert.id,
                actor_id=UUID(int=0), event_type='generated'))


async def run_alerts(database_url,stop,health=None):
    while not stop.is_set():
        try:
            await asyncio.to_thread(process_alerts,identity_engine(database_url))
            if health:
                health.completed(True)
        except (SQLAlchemyError, ValueError, KeyError, TypeError):
            # No raw scan, indicator, or credential is logged.
            logger.warning('Automatic alert processing unavailable; retrying')
            if health:
                health.completed(False)
        try:
            await asyncio.wait_for(stop.wait(),timeout=5)
        except TimeoutError:
            pass


@asynccontextmanager
async def application_lifespan(app):
    runtime = Readiness() if app is not None else None
    if runtime:
        app.state.readiness = runtime
    with database_lifecycle.lifespan():
        try:
            async with scheduler_lifespan(app):
                database_url = os.getenv('PERSISTGUARD_DATABASE_URL')
                if not database_url:
                    yield
                    return
                stop = asyncio.Event()
                health = worker_health(app, "alerts")
                if health is not None:
                    task = start_supervised_worker(
                        "alerts",
                        lambda: run_alerts(database_url, stop, health),
                        stop,
                        health,
                        max_healthy_gap_seconds=30,
                    )
                else:
                    task = asyncio.create_task(
                        run_alerts(database_url, stop)
                    )
                try:
                    yield
                finally:
                    if runtime:
                        runtime.begin_drain()
                    stop.set()

                    if runtime:
                        await runtime.wait_for_consumer(task)
                    else:
                        await task
        finally:
            if runtime:
                await runtime.close()


def summary(row):
    return {name:getattr(row,name) for name in ('id','scan_job_id','endpoint_id','hostname','severity','score','finding_count','attack_techniques','assigned_to_id','status','revision','detected_at','created_at','resolution_comment','resolved_by','resolved_by_name','resolved_at')}


def counts(session, scope):
    result = dict.fromkeys(('new','in_progress','resolved'),0)
    result.update(dict(session.execute(select(DetectionAlert.status,func.count()).where(scope).group_by(DetectionAlert.status)).all()))
    return result


@router.get('/api/alerts')
def list_alerts(user:Reader,session:DB,response:Response,
    query:Annotated[str,Query(max_length=250)]='',status:AlertStatus|None=None,severity:Severity|None=None,
    alert_id:Annotated[str|None,Query(max_length=20)]=None,
    offset:Annotated[int,Query(ge=0,le=2_147_483_600)]=0):
    scope = DetectionAlert.organization_id == user.organization_id
    filtered = scope
    try:
        alert_sequence_filter = parse_alert_id_sequence(alert_id)
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error)) from error
    # Human-readable IDs are stable, chronological, and scoped to the authenticated tenant.
    # Detection alerts are immutable; ordering by created_at + UUID gives a deterministic tie-break.
    alert_sequence = select(
        DetectionAlert.id.label("alert_uuid"),
        func.row_number().over(
            partition_by=DetectionAlert.organization_id,
            order_by=(DetectionAlert.created_at.asc(), DetectionAlert.id.asc()),
        ).label("sequence"),
    ).where(DetectionAlert.organization_id == user.organization_id).subquery()
    if alert_sequence_filter is not None:
        filtered &= alert_sequence.c.sequence == alert_sequence_filter
    if query.strip():
        term = query.strip()
        filtered &= or_(
            DetectionAlert.hostname.icontains(term, autoescape=True),
            cast(Endpoint.ip_addresses, Text).icontains(term, autoescape=True),
            cast(Endpoint.mac_addresses, Text).icontains(term, autoescape=True),
        )
    if status is not None:
        filtered &= DetectionAlert.status == status
    if severity is not None:
        filtered &= DetectionAlert.severity == severity
    response.headers['Cache-Control']='no-store'
    assignee_name = select(func.coalesce(func.nullif(User.display_name, ''), User.email)).where(
        User.id == DetectionAlert.assigned_to_id, User.organization_id == DetectionAlert.organization_id
    ).scalar_subquery()
    rows = session.execute(select(DetectionAlert, TenantGroup.name.label("group_name"), alert_sequence.c.sequence, assignee_name.label("assignee_name"))
        .join(alert_sequence, alert_sequence.c.alert_uuid == DetectionAlert.id)
        .outerjoin(Endpoint, and_(Endpoint.id == DetectionAlert.endpoint_id,
                                  Endpoint.organization_id == DetectionAlert.organization_id))
        .outerjoin(TenantGroup, and_(TenantGroup.id == Endpoint.group_id,
                                     TenantGroup.organization_id == DetectionAlert.organization_id))
        .options(defer(DetectionAlert.evidence)).where(filtered)
        .order_by(DetectionAlert.created_at.desc(),DetectionAlert.id.desc()).offset(offset).limit(25)).all()
    # Processor timestamps come from persisted receipts; GET never generates.
    last = session.scalar(select(func.max(AlertEvaluation.evaluated_at)).where(AlertEvaluation.organization_id == user.organization_id))
    rows = list(rows)
    suppression_scope = (AlertEvaluation.organization_id == user.organization_id) & (AlertEvaluation.suppressed_alert_id.is_not(None))
    suppressed_total = session.scalar(select(func.count()).select_from(AlertEvaluation).where(suppression_scope))
    per_alert = dict(session.execute(select(AlertEvaluation.suppressed_alert_id, func.count())
        .where(suppression_scope, AlertEvaluation.suppressed_alert_id.in_([row.id for row, _, _, _ in rows]))
        .group_by(AlertEvaluation.suppressed_alert_id)).all())
    total = session.scalar(select(func.count()).select_from(DetectionAlert)
        .join(alert_sequence, alert_sequence.c.alert_uuid == DetectionAlert.id)
        .outerjoin(Endpoint, and_(Endpoint.id == DetectionAlert.endpoint_id,
                                  Endpoint.organization_id == DetectionAlert.organization_id))
        .where(filtered))
    return {'suppressed_total':suppressed_total,'alerts':[
                {**summary(row),'alert_id':format_alert_id(sequence),'group_name':group_name,
                 'assignee_name':assignee_name,'suppressed_count':per_alert.get(row.id,0)}
                for row, group_name, sequence, assignee_name in rows
            ],'counts':counts(session,scope),'total':total,
            'page_size':25,'can_manage':user.role in ('admin','analyst'),'last_evaluated_at':last}


class SuppressionSettings(BaseModel):
    model_config = ConfigDict(extra='forbid')
    enabled: bool = Field(strict=True)
    cooldown_hours: int = Field(ge=1, le=72, strict=True)
    revision: int = Field(ge=1, strict=True)


def policy_summary(org, user):
    return {'enabled': org.suppression_enabled, 'cooldown_hours': org.suppression_hours,
            'revision': org.suppression_revision, 'can_manage': user.role == 'admin' and user.organization_active}


@router.get('/api/alerts/suppression-settings')
def get_suppression_settings(user:Reader, session:DB, response:Response):
    org = session.get(Organization, user.organization_id)
    response.headers['Cache-Control'] = 'no-store'
    return policy_summary(org, user)


@router.patch('/api/alerts/suppression-settings')
def update_suppression_settings(data:SuppressionSettings, user:Actor, session:DB, response:Response):
    if not user.organization_active or user.role != 'admin':
        commit_audit_event(session,user,'alerts.suppression_settings',403)
        raise HTTPException(403,'Access denied')
    org = session.scalar(select(Organization).where(Organization.id == user.organization_id).with_for_update())
    if org.status != 'active':
        raise HTTPException(403,'Access denied')
    if org.suppression_revision != data.revision:
        raise HTTPException(409,'Settings changed. Refresh before updating.')
    org.suppression_enabled = data.enabled
    org.suppression_hours = data.cooldown_hours
    org.suppression_revision += 1
    result = policy_summary(org, user)
    commit_audit_event(session,user,'alerts.suppression_settings',200,target_id=org.id)
    response.headers['Cache-Control'] = 'no-store'
    return result


@router.get('/api/alerts/{alert_id}/suppressed')
def list_suppressed(alert_id:UUID,user:Reader,session:DB,response:Response,
                    offset:Annotated[int,Query(ge=0,le=2_147_483_600)]=0):
    if session.scalar(select(DetectionAlert.id).where(DetectionAlert.id == alert_id,
            DetectionAlert.organization_id == user.organization_id)) is None:
        raise HTTPException(404,'Alert not found')
    scope = (AlertEvaluation.organization_id == user.organization_id) & (AlertEvaluation.suppressed_alert_id == alert_id)
    rows = session.scalars(select(AlertEvaluation).where(scope).order_by(
        AlertEvaluation.evaluated_at.desc(),AlertEvaluation.scan_job_id.desc()).offset(offset).limit(25))
    response.headers['Cache-Control'] = 'no-store'
    return {'total':session.scalar(select(func.count()).select_from(AlertEvaluation).where(scope)),
            'page_size':25,'observations':[{'scan_job_id':row.scan_job_id,'evaluated_at':row.evaluated_at,
                'finding_count':row.finding_count,'evidence':row.suppressed_evidence} for row in rows]}


@router.get('/api/alerts/endpoints')
def alert_endpoint_suggestions(user:Reader, session:DB, response:Response, query:Annotated[str,Query(min_length=1,max_length=250)], limit:Annotated[int,Query(ge=1,le=10)]=8):
    response.headers['Cache-Control'] = 'no-store'
    term = query.strip()
    if not term:
        return {'endpoints':[]}
    rows = session.scalars(select(Endpoint).where(
        Endpoint.organization_id == user.organization_id,
        or_(
            Endpoint.hostname.icontains(term, autoescape=True),
            cast(Endpoint.ip_addresses, Text).icontains(term, autoescape=True),
            cast(Endpoint.mac_addresses, Text).icontains(term, autoescape=True),
        ),
    ).order_by(Endpoint.hostname).limit(limit)).all()
    return {'endpoints':[{'id':str(row.id),'hostname':row.hostname,'ip_addresses':row.ip_addresses,'mac_addresses':row.mac_addresses,'os_family':row.os_family} for row in rows]}

@router.get('/api/alerts/assignees')
def list_alert_assignees(user:Reader,session:DB,response:Response):
    if not user.organization_active:
        raise HTTPException(403, 'No active tenant account')
    rows = session.execute(select(User.id, User.display_name, User.email, User.role)
        .where(User.organization_id == user.organization_id, User.is_active.is_(True), User.platform_admin.is_(False))
        .order_by(func.lower(User.display_name), func.lower(User.email), User.id)).all()
    response.headers['Cache-Control'] = 'no-store'
    return {
        'current_user_id': str(user.user_id),
        'can_manage': user.role in ('admin', 'analyst'),
        'users': [
            {'id': str(row.id), 'display_name': row.display_name or row.email,
             'email': row.email, 'role': row.role}
            for row in rows
        ],
    }


class AlertAssignment(BaseModel):
    model_config = ConfigDict(extra='forbid')
    revision: int = Field(ge=1)
    assignee_id: UUID | None


@router.patch('/api/alerts/{alert_id}/assignee')
def assign_alert(alert_id:UUID,data:AlertAssignment,user:Actor,session:DB,response:Response):
    if not user.organization_active or user.role not in ('admin', 'analyst'):
        commit_audit_event(session, user, 'alerts.assigned', 403, target_id=alert_id)
        raise HTTPException(403, 'Access denied')
    row = session.scalar(select(DetectionAlert).where(
        DetectionAlert.id == alert_id,
        DetectionAlert.organization_id == user.organization_id,
    ).with_for_update())
    if row is None:
        raise HTTPException(404, 'Alert not found')
    if row.revision != data.revision:
        raise HTTPException(409, 'Alert changed. Refresh before updating its assignee.')
    assignee = None
    if data.assignee_id is not None:
        assignee = session.scalar(select(User).where(
            User.id == data.assignee_id,
            User.organization_id == user.organization_id,
            User.is_active.is_(True),
            User.platform_admin.is_(False),
        ))
        if assignee is None:
            raise HTTPException(404, 'Assignee not found in this tenant.')
    previous_assignee_id = row.assigned_to_id
    if previous_assignee_id != data.assignee_id:
        row.assigned_to_id = data.assignee_id
        row.revision += 1
        session.add(AlertActivityEvent(
            organization_id=user.organization_id,
            alert_id=row.id,
            actor_id=user.user_id,
            event_type='assigned',
            previous_assignee_id=previous_assignee_id,
            assignee_id=data.assignee_id,
        ))
        commit_audit_event(session, user, 'alerts.assigned', 200, target_id=alert_id)
    response.headers['Cache-Control'] = 'no-store'
    return {
        **summary(row),
        'assignee_name': (assignee.display_name or assignee.email) if assignee else None,
    }


@router.get('/api/alerts/{alert_id}')
def get_alert(alert_id:UUID,user:Reader,session:DB,response:Response):
    row = session.scalar(select(DetectionAlert).where(
        DetectionAlert.id == alert_id,
        DetectionAlert.organization_id == user.organization_id,
    ))
    if row is None:
        raise HTTPException(404,'Alert not found')
    alert_sequence = select(
        DetectionAlert.id.label('alert_uuid'),
        func.row_number().over(partition_by=DetectionAlert.organization_id,
            order_by=(DetectionAlert.created_at.asc(), DetectionAlert.id.asc())).label('sequence'),
    ).where(DetectionAlert.organization_id == user.organization_id).subquery()
    sequence = session.scalar(select(alert_sequence.c.sequence).where(alert_sequence.c.alert_uuid == row.id))
    response.headers['Cache-Control']='no-store'
    endpoint = session.execute(select(Endpoint, TenantGroup.name.label('group_name'))
        .outerjoin(TenantGroup, and_(TenantGroup.id == Endpoint.group_id,
                                     TenantGroup.organization_id == Endpoint.organization_id))
        .where(Endpoint.id == row.endpoint_id,
               Endpoint.organization_id == user.organization_id)).first()
    endpoint_data = None
    if endpoint is not None:
        device, group_name = endpoint
        endpoint_data = {
            'id': str(device.id),
            'hostname': device.hostname,
            'os_family': device.os_family,
            'os_version': device.os_version,
            'agent_version': device.agent_version,
            'status': device.status,
            'last_seen': device.last_seen,
            'ip_addresses': device.ip_addresses,
            'mac_addresses': device.mac_addresses,
            'group_name': group_name,
        }
    assignee_name = session.scalar(select(func.coalesce(func.nullif(User.display_name, ''), User.email)).where(
        User.id == row.assigned_to_id, User.organization_id == user.organization_id
    )) if row.assigned_to_id else None
    job = session.scalar(select(ScanJob).where(
        ScanJob.id == row.scan_job_id, ScanJob.organization_id == user.organization_id
    ))
    execution = None if job is None else {
        'scan_job_id': str(job.id),
        'scan_type': job.scan_type,
        'status': job.status,
        'created_at': job.created_at,
        'finished_at': job.finished_at,
    }
    ActorUser = aliased(User)
    PreviousAssignee = aliased(User)
    AssignedUser = aliased(User)
    timeline_rows = session.execute(
        select(
            AlertActivityEvent,
            ActorUser.display_name,
            ActorUser.email,
            PreviousAssignee.display_name,
            PreviousAssignee.email,
            AssignedUser.display_name,
            AssignedUser.email,
        )
        .outerjoin(ActorUser, and_(
            ActorUser.id == AlertActivityEvent.actor_id,
            ActorUser.organization_id == AlertActivityEvent.organization_id,
        ))
        .outerjoin(PreviousAssignee, and_(
            PreviousAssignee.id == AlertActivityEvent.previous_assignee_id,
            PreviousAssignee.organization_id == AlertActivityEvent.organization_id,
        ))
        .outerjoin(AssignedUser, and_(
            AssignedUser.id == AlertActivityEvent.assignee_id,
            AssignedUser.organization_id == AlertActivityEvent.organization_id,
        ))
        .where(
            AlertActivityEvent.alert_id == row.id,
            AlertActivityEvent.organization_id == user.organization_id,
        )
        .order_by(AlertActivityEvent.occurred_at, AlertActivityEvent.id)
    ).all()
    timeline = [{
        'id': str(event.id),
        'event_type': event.event_type,
        'label': {'generated': 'Alert generated', 'assigned': 'Assignee changed', 'triaged': 'Alert status updated'}[event.event_type],
        'actor_id': str(event.actor_id),
        'actor_name': 'System' if event.actor_id == UUID(int=0) else (actor_display_name or actor_email or 'Unknown user'),
        'previous_assignee_id': str(event.previous_assignee_id) if event.previous_assignee_id else None,
        'previous_assignee_name': previous_display_name or previous_email,
        'assignee_id': str(event.assignee_id) if event.assignee_id else None,
        'assignee_name': assigned_display_name or assigned_email,
        'previous_status': event.previous_status,
        'new_status': event.new_status,
        'occurred_at': event.occurred_at,
    } for event, actor_display_name, actor_email, previous_display_name, previous_email, assigned_display_name, assigned_email in timeline_rows]

    evidence = row.evidence
    return {
        **summary(row),
        'alert_id': format_alert_id(sequence),
        'assignee_name': assignee_name,
        'endpoint': endpoint_data,
        'evidence': evidence,
        'artifacts': evidence.get('findings', []),
        'execution': execution,
        'timeline': timeline,
        'can_manage': user.role in ('admin','analyst'),
    }




class Triage(BaseModel):
    model_config=ConfigDict(extra='forbid')
    revision:int=Field(ge=1)
    status:AlertStatus
    comment:str|None=Field(default=None,max_length=2000)


@router.patch('/api/alerts/{alert_id}')
def triage_alert(alert_id:UUID,data:Triage,user:Actor,session:DB,response:Response):
    if not user.organization_active or user.role not in ('admin','analyst'):
        commit_audit_event(session,user,'alerts.triage',403,target_id=alert_id)
        raise HTTPException(403,'Access denied')
    row = session.scalar(select(DetectionAlert).where(DetectionAlert.id == alert_id,DetectionAlert.organization_id == user.organization_id).with_for_update())
    if row is None:
        raise HTTPException(404,'Alert not found')
    if row.revision != data.revision:
        raise HTTPException(409,'Alert changed. Refresh before updating its status.')
    previous_status = row.status
    if data.status == 'resolved':
        comment = (data.comment or '').strip()
        if not comment:
            raise HTTPException(422,'A resolution comment is required.')
        actor = session.get(User, user.user_id)
        row.resolution_comment = comment
        row.resolved_by = user.user_id
        row.resolved_by_name = (actor.display_name or actor.email) if actor else str(user.user_id)
        row.resolved_at = func.now()
    else:
        row.resolution_comment = None
        row.resolved_by = None
        row.resolved_by_name = None
        row.resolved_at = None
    row.status,row.revision=data.status,row.revision+1
    session.add(AlertActivityEvent(
        organization_id=user.organization_id, alert_id=row.id, actor_id=user.user_id,
        event_type='triaged', previous_status=previous_status, new_status=data.status,
    ))
    commit_audit_event(session,user,'alerts.triage',200,target_id=alert_id)
    response.headers['Cache-Control']='no-store'
    return summary(row)
