"""One indicator catalog, inferred types, and Blocklist membership."""
import re
from ipaddress import ip_address
from typing import Annotated, Literal
from uuid import UUID
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field, StringConstraints
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from persistguard.auth import AuthenticatedUser, database_session, linked_account, local_identity
from persistguard.audit import commit_audit_event
from persistguard.integrations import PrivateIntegrationRoute
from persistguard.ioc_matching import IndicatorKind, normalize_indicator, url_indicator
from persistguard.models import Indicator

class CatalogRoute(PrivateIntegrationRoute):
    validation_message = 'Check the entity, severity, comment, and record revision.'


router=APIRouter(tags=['Indicator catalog'],route_class=CatalogRoute)
DB=Annotated[Session,Depends(database_session)]
Reader=Annotated[AuthenticatedUser,Depends(local_identity)]
Actor=Annotated[AuthenticatedUser,Depends(linked_account)]
Severity=Literal['critical','high','medium','low','info']


def infer_indicator(raw):
    value=raw.strip()
    try:
        if value.lower().startswith(('http://','https://')):
            return 'url',url_indicator(value)[0]
        if re.fullmatch(r'[0-9a-fA-F]{64}',value):
            return 'sha256',value.lower()
        try:
            return 'ip',str(ip_address(value))
        except ValueError:
            pass
        # Invalid numeric IPv4 and shorter hashes must not become fake domains.
        if re.fullmatch(r'[0-9.]+',value) or re.fullmatch(r'[0-9a-fA-F]{32}|[0-9a-fA-F]{40}',value):
            raise ValueError()
        return 'domain',normalize_indicator('domain',value)
    except (ValueError,UnicodeError):
        raise HTTPException(422,'Enter an IP address, domain, HTTP(S) URL, or 64-character SHA-256 hash.') from None


def data(row):
    return {name:getattr(row,name) for name in ('id','kind','value','comment','severity','is_blocklisted','revision','created_at','updated_at')}


def authorize(user,session,action):
    if not user.organization_active or user.role not in ('admin','analyst'):
        commit_audit_event(session,user,action,403)
        raise HTTPException(403,'Access denied')


class Entity(BaseModel):
    model_config=ConfigDict(extra='forbid')
    value:Annotated[str,StringConstraints(strip_whitespace=True,min_length=1,max_length=2048)]


class IndicatorInput(Entity):
    kind:IndicatorKind|None=None  # Legacy clients may supply a matching type.
    comment:Annotated[str,StringConstraints(max_length=2000,pattern=r'^[^\x00]*$')]=''
    severity:Severity='medium'
    is_blocklisted:bool=False


class IndicatorUpdate(IndicatorInput):
    revision:int=Field(ge=1)


class Revision(BaseModel):
    model_config=ConfigDict(extra='forbid')
    revision:int=Field(ge=1)


@router.post('/api/iocs/infer')
def infer(data:Entity,user:Reader):
    kind,value=infer_indicator(data.value)
    return {'kind':kind,'value':value}


def listing(user,session,offset,query,blocklist):
    scope=Indicator.organization_id == user.organization_id
    if blocklist:
        scope &= Indicator.is_blocklisted.is_(True)
    if query.strip():
        scope &= (Indicator.value.icontains(query.strip(),autoescape=True) | Indicator.comment.icontains(query.strip(),autoescape=True))
    rows=session.scalars(select(Indicator).where(scope).order_by(Indicator.created_at.desc(),Indicator.id).offset(offset).limit(50))
    return {'entries':[data(row) for row in rows],'total':session.scalar(select(func.count()).select_from(Indicator).where(scope)),
            'can_manage':user.role in ('admin','analyst'),'page_size':50}


@router.get('/api/iocs')
def list_iocs(user:Reader,session:DB,offset:Annotated[int,Query(ge=0,le=2_147_483_600)]=0,query:Annotated[str,Query(max_length=250)]=''):
    return listing(user,session,offset,query,False)


@router.get('/api/blocklist')
def list_blocklist(user:Reader,session:DB,offset:Annotated[int,Query(ge=0,le=2_147_483_600)]=0,query:Annotated[str,Query(max_length=250)]=''):
    return listing(user,session,offset,query,True)


def parsed(body):
    kind,value=infer_indicator(body.value)
    if body.kind is not None and body.kind != kind:
        raise HTTPException(422,'The supplied type does not match the indicator.')
    return kind,value


def create(body,user,session,blocklist):
    authorize(user,session,'blocklist.add' if blocklist else 'indicators.create')
    kind,value=parsed(body)
    row=session.scalar(select(Indicator).where(Indicator.organization_id == user.organization_id,Indicator.kind == kind,Indicator.value == value).with_for_update())
    if row:
        if not blocklist:
            raise HTTPException(409,'IOC already exists. Open its Edit action instead.')
        if any(getattr(row,name) != getattr(body,name) for name in ('comment','severity') if name in body.model_fields_set):
            raise HTTPException(409,'IOC already exists with different metadata. Edit it in IOCs to add Blocklist membership.')
        if not row.is_blocklisted:
            row.is_blocklisted,row.revision=True,row.revision+1
            row.updated_at=func.clock_timestamp()
    else:
        row=Indicator(organization_id=user.organization_id,kind=kind,value=value,comment=body.comment,severity=body.severity,
                      is_blocklisted=blocklist or body.is_blocklisted)
        session.add(row)
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        raise HTTPException(409,'IOC already exists. Refresh before editing it.') from None
    commit_audit_event(session,user,'blocklist.add' if blocklist else 'indicators.create',200 if blocklist else 201,target_id=row.id)
    return data(row)


@router.post('/api/iocs',status_code=201)
def create_ioc(body:IndicatorInput,user:Actor,session:DB):
    return create(body,user,session,False)


@router.post('/api/blocklist')
def create_blocklist(body:IndicatorInput,user:Actor,session:DB):
    return create(body,user,session,True)


def owned(indicator_id,revision,user,session,blocklist):
    scope=(Indicator.id == indicator_id) & (Indicator.organization_id == user.organization_id)
    if blocklist:
        scope &= Indicator.is_blocklisted.is_(True)
    row=session.scalar(select(Indicator).where(scope).with_for_update())
    if row is None:
        raise HTTPException(404,'Indicator not found')
    if revision != row.revision:
        raise HTTPException(409,'IOC changed. Close the modal and refresh before editing again.')
    return row


@router.patch('/api/iocs/{indicator_id}')
@router.patch('/api/blocklist/{indicator_id}')
def update_indicator(indicator_id:UUID,body:IndicatorUpdate,user:Actor,session:DB):
    authorize(user,session,'indicators.update')
    row=owned(indicator_id,body.revision,user,session,False)
    row.kind,row.value=parsed(body)
    row.comment,row.severity,row.is_blocklisted=body.comment,body.severity,body.is_blocklisted
    row.revision+=1
    row.updated_at=func.clock_timestamp()
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        raise HTTPException(409,'Another IOC already uses that entity.') from None
    commit_audit_event(session,user,'indicators.update',200,target_id=row.id)
    return data(row)


@router.delete('/api/iocs/{indicator_id}')
def delete_ioc(indicator_id:UUID,body:Revision,user:Actor,session:DB):
    authorize(user,session,'indicators.delete')
    row=owned(indicator_id,body.revision,user,session,False)
    session.delete(row)
    commit_audit_event(session,user,'indicators.delete',200,target_id=indicator_id)
    return {'deleted':True}


@router.delete('/api/blocklist/{indicator_id}')
def remove_blocklist(indicator_id:UUID,body:Revision,user:Actor,session:DB):
    authorize(user,session,'blocklist.remove')
    row=owned(indicator_id,body.revision,user,session,True)
    row.is_blocklisted=False
    row.revision+=1
    row.updated_at=func.clock_timestamp()
    commit_audit_event(session,user,'blocklist.remove',200,target_id=indicator_id)
    return {'removed':True,'ioc_retained':True}
