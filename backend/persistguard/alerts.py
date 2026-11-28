"""Automatic, immutable detection snapshots with tenant-scoped triage."""
import asyncio
import logging
import os
from contextlib import asynccontextmanager
from typing import Annotated, Literal
from uuid import UUID
from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, defer
from persistguard.audit import commit_audit_event
from persistguard.auth import database_session, identity_engine, linked_account, local_identity, AuthenticatedUser
from persistguard.models import AlertEvaluation, DetectionAlert, Endpoint, Indicator, Organization, PublishedDetectionRule, DetectionRule, ScanJob, AuditEvent
from persistguard.ioc_matching import build_ioc_index
from persistguard.scan_schedules import scheduler_lifespan

logger = logging.getLogger(__name__)
router = APIRouter(tags=['Alerts'])
DB = Annotated[Session, Depends(database_session)]
Reader = Annotated[AuthenticatedUser, Depends(local_identity)]
Actor = Annotated[AuthenticatedUser, Depends(linked_account)]
AlertStatus = Literal['new','in_progress','resolved']
Severity = Literal['critical','high','medium','low','info']


def process_alerts(engine, limit=20):
    # Each worker locks one terminal scan, then commits its evaluation + alert in
    # the same transaction. Empty receipts also prevent repeated evaluation.
    from persistguard.api import scan_assessment, scored_findings, finding_evidence, matching_rule
    for _ in range(limit):
        with Session(engine) as session, session.begin():
            job = session.scalar(select(ScanJob).join(Organization, Organization.id == ScanJob.organization_id)
                .where(Organization.status == 'active', ScanJob.status.in_(('completed','partial')),
                    ScanJob.result.is_not(None), ScanJob.finished_at.is_not(None),
                    ~select(AlertEvaluation.scan_job_id).where(AlertEvaluation.scan_job_id == ScanJob.id).exists())
                .order_by(ScanJob.finished_at,ScanJob.id).limit(1).with_for_update(of=ScanJob,skip_locked=True))
            if job is None:
                return
            published = list(session.scalars(select(PublishedDetectionRule).join(DetectionRule,
                (DetectionRule.id == PublishedDetectionRule.rule_id) & (DetectionRule.published_version == PublishedDetectionRule.version))
                .where(DetectionRule.organization_id == job.organization_id,DetectionRule.enabled.is_(True))
                .order_by(DetectionRule.id)))
            indicators = build_ioc_index(session.execute(select(Indicator.kind,Indicator.value).where(Indicator.organization_id == job.organization_id)))
            assessment = scan_assessment(job,session,(tuple(matching_rule(row) for row in published),indicators))
            findings = [{'source':source, **finding_evidence(finding,assessment)} for source,finding in scored_findings(assessment)]
            session.add(AlertEvaluation(scan_job_id=job.id,organization_id=job.organization_id,finding_count=len(findings)))
            if not findings:
                continue
            maximum = max(findings,key=lambda row:row['score'])
            hostname = session.scalar(select(Endpoint.hostname).where(Endpoint.id == job.endpoint_id,Endpoint.organization_id == job.organization_id))
            alert = DetectionAlert(organization_id=job.organization_id,scan_job_id=job.id,endpoint_id=job.endpoint_id,
                hostname=hostname,severity=maximum['severity'],score=maximum['score'],finding_count=len(findings),detected_at=job.finished_at,
                evidence={'schema_version':1,'findings':findings,'scan_status':job.status,
                    'collectors':{source:{'status':collector['status'],'error':collector.get('error')} for source,collector in assessment['collectors'].items()},
                    'rules':[{'id':str(row.rule_id),'version':row.version,'name':row.name,'source':row.source,'field':row.field,
                              'pattern':row.pattern,'score':row.score} for row in published]})
            session.add(alert)
            session.flush()
            session.add(AuditEvent(organization_id=job.organization_id,actor_id=UUID(int=0),action='alerts.generated',status_code=201,target_id=alert.id))


async def run_alerts(database_url,stop):
    while not stop.is_set():
        try:
            await asyncio.to_thread(process_alerts,identity_engine(database_url))
        except (SQLAlchemyError, ValueError, KeyError, TypeError):
            # No raw scan, indicator, or credential is logged.
            logger.warning('Automatic alert processing unavailable; retrying')
        try:
            await asyncio.wait_for(stop.wait(),timeout=5)
        except TimeoutError:
            pass


@asynccontextmanager
async def application_lifespan(app):
    async with scheduler_lifespan(app):
        database_url = os.getenv('PERSISTGUARD_DATABASE_URL')
        if not database_url:
            yield
            return
        stop = asyncio.Event()
        task = asyncio.create_task(run_alerts(database_url,stop))
        try:
            yield
        finally:
            stop.set()
            await task


def summary(row):
    return {name:getattr(row,name) for name in ('id','scan_job_id','endpoint_id','hostname','severity','score','finding_count','status','revision','detected_at','created_at')}


def counts(session, scope):
    result = dict.fromkeys(('new','in_progress','resolved'),0)
    result.update(dict(session.execute(select(DetectionAlert.status,func.count()).where(scope).group_by(DetectionAlert.status)).all()))
    return result


@router.get('/api/alerts')
def list_alerts(user:Reader,session:DB,response:Response,
    query:Annotated[str,Query(max_length=250)]='',status:AlertStatus|None=None,severity:Severity|None=None,
    offset:Annotated[int,Query(ge=0,le=2_147_483_600)]=0):
    scope = DetectionAlert.organization_id == user.organization_id
    filtered = scope
    if query.strip():
        filtered &= DetectionAlert.hostname.icontains(query.strip(),autoescape=True)
    if status is not None:
        filtered &= DetectionAlert.status == status
    if severity is not None:
        filtered &= DetectionAlert.severity == severity
    response.headers['Cache-Control']='no-store'
    rows = session.scalars(select(DetectionAlert).options(defer(DetectionAlert.evidence)).where(filtered)
        .order_by(DetectionAlert.created_at.desc(),DetectionAlert.id.desc()).offset(offset).limit(25))
    # Processor timestamps come from persisted receipts; GET never generates.
    last = session.scalar(select(func.max(AlertEvaluation.evaluated_at)).where(AlertEvaluation.organization_id == user.organization_id))
    return {'alerts':[summary(row) for row in rows],'counts':counts(session,scope),'total':session.scalar(select(func.count()).select_from(DetectionAlert).where(filtered)),
            'page_size':25,'can_manage':user.role in ('admin','analyst'),'last_evaluated_at':last}


@router.get('/api/alerts/{alert_id}')
def get_alert(alert_id:UUID,user:Reader,session:DB,response:Response):
    row = session.scalar(select(DetectionAlert).where(DetectionAlert.id == alert_id,DetectionAlert.organization_id == user.organization_id))
    if row is None:
        raise HTTPException(404,'Alert not found')
    response.headers['Cache-Control']='no-store'
    return {**summary(row),'evidence':row.evidence,'can_manage':user.role in ('admin','analyst')}


class Triage(BaseModel):
    model_config=ConfigDict(extra='forbid')
    revision:int=Field(ge=1)
    status:AlertStatus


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
    row.status,row.revision=data.status,row.revision+1
    commit_audit_event(session,user,'alerts.triage',200,target_id=alert_id)
    response.headers['Cache-Control']='no-store'
    return summary(row)
