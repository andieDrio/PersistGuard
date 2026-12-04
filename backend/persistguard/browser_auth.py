"""Normal browser sign-in and persistent, revocable sessions."""
import hmac
import json
import re
from datetime import UTC, datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from persistguard.audit import commit_audit_event
from persistguard.auth import AuthenticatedUser, database_session, local_identity
from persistguard.browser_sessions import (
    BrowserSessions,
    SESSION_SECONDS,
    StoreUnavailable,
    session_cookie_name,
    allowed_origin,
    insecure_loopback,
    normalized_login,
    verify_password,
)
from persistguard.models import Organization, User

router = APIRouter(tags=["Browser authentication"])
DB = Annotated[Session,Depends(database_session)]
UserIdentity = Annotated[AuthenticatedUser,Depends(local_identity)]


def response(data, status=200):
    return JSONResponse(data,status_code=status,headers={"Cache-Control":"no-store","Pragma":"no-cache"})


def origin_required(request):
    try:
        if not allowed_origin(request.headers.get("origin")):
            raise HTTPException(403,"Invalid browser request.")
    except StoreUnavailable as error:
        raise HTTPException(503,"Sign-in is not configured. Contact the administrator.") from error


def configured_store():
    try:
        return BrowserSessions.configured()
    except StoreUnavailable as error:
        raise HTTPException(503,"Sign-in is not configured. Contact the administrator.") from error


def session_response(record):
    return response({"authenticated":True,"csrf_token":record["csrf"],
                     "expires_at":datetime.fromtimestamp(record["expires_at"],UTC).isoformat()})


@router.post("/api/auth/login")
async def login(request:Request, session:DB):
    origin_required(request)
    store = configured_store()
    # Never use request-model validation that echoes submitted passwords in its
    # error payload. Bound the stream before decoding and return generic errors.
    if request.headers.get("content-type", "").split(";",1)[0].strip().lower() != "application/json":
        raise HTTPException(400,"Enter your username and password.")
    raw = bytearray()
    async for chunk in request.stream():
        raw.extend(chunk)
        if len(raw)>4096:
            raise HTTPException(413,"Sign-in request is too large.")
    try:
        body = json.loads(raw)
        if not isinstance(body,dict) or set(body)!={"username","password"}:
            raise ValueError
        username,password = body["username"],body["password"]
        if not isinstance(username,str) or not isinstance(password,str) or not re.fullmatch(r"[A-Za-z0-9._-]{3,64}",username) or not 1<=len(password)<=128:
            raise ValueError
        username = normalized_login(username)
        password.encode("utf-8")
    except (ValueError,TypeError,UnicodeError) as error:
        raise HTTPException(400,"Enter your username and password.") from error
    return await run_in_threadpool(authenticate,request,session,store,username,password)


def authenticate(request, session, store, username, password):
    token = None
    try:
        credential = store.credential(username)
        if not store.attempt(username):
            return response({"detail":"Too many sign-in attempts. Try again in five minutes."},429)
        valid = verify_password(password,credential)
        row = session.execute(select(User,Organization.status).join(User.organization).where(
            User.id == UUID(credential["user_id"]) if credential else User.id == UUID(int=0)
        )).one_or_none()
        linked = bool(row and credential and row.User.identity_issuer == credential["issuer"] and row.User.identity_subject == credential["subject"])
        if not valid or not linked or row.status != "active" or not row.User.is_active:
            if linked:
                actor = AuthenticatedUser(credential["subject"],row.User.id,row.User.organization_id,row.User.role,row.status=="active",row.User.platform_admin,row.User.organization_id)
                commit_audit_event(session,actor,"auth.login",401)
            return response({"detail":"Username or password is incorrect."},401)
        user = row.User
        actor = AuthenticatedUser(user.identity_subject,user.id,user.organization_id,user.role,True,user.platform_admin,user.organization_id)
        store.accepted(username)
        token,record = store.create(credential)
        try:
            commit_audit_event(session,actor,"auth.login",200)
        except Exception:
            store.revoke(token)
            raise
        previous = request.cookies.get(session_cookie_name())
        if previous:
            store.revoke(previous)
        result = session_response(record)
        result.set_cookie(session_cookie_name(),token,max_age=SESSION_SECONDS,httponly=True,secure=not insecure_loopback(),samesite="strict",path="/")
        return result
    except (StoreUnavailable,KeyError,ValueError,TypeError) as error:
        if token:
            store.revoke(token)
        raise HTTPException(503,"Authentication unavailable") from error


@router.get("/api/auth/session")
def browser_session(request:Request, user:UserIdentity):
    # The local_identity dependency rechecks DB account, role and organization.
    try:
        record = configured_store().load(request.cookies.get(session_cookie_name()))
        if record is None or record["user_id"] != str(user.user_id):
            raise HTTPException(401,"Sign in to continue.")
        return session_response(record)
    except StoreUnavailable as error:
        raise HTTPException(503,"Authentication unavailable") from error


@router.post("/api/auth/logout")
def logout(request:Request, session:DB):
    origin_required(request)
    store = configured_store()
    token = request.cookies.get(session_cookie_name())
    try:
        record = store.load(token)
        if record and not hmac.compare_digest(request.headers.get("x-csrf-token","").encode("utf-8"),record["csrf"].encode("utf-8")):
            raise HTTPException(403,"Invalid browser request.")
        store.revoke(token)
    except StoreUnavailable as error:
        raise HTTPException(503,"Authentication unavailable") from error
    result = response({"authenticated":False})
    result.delete_cookie(session_cookie_name(),httponly=True,secure=not insecure_loopback(),samesite="strict",path="/")
    if record:
        row = session.get(User,UUID(record["user_id"]))
        if row:
            actor = AuthenticatedUser(record["subject"],row.id,row.organization_id,row.role,True,row.platform_admin,row.organization_id)
            try:
                commit_audit_event(session,actor,"auth.logout",200)
            except HTTPException:
                # Revocation/cookie removal still take effect if audit is down.
                result.status_code = 503
                result.body = b'{"detail":"Signed out; audit logging is temporarily unavailable."}'
                result.headers["content-length"] = str(len(result.body))
    return result
