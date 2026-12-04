import os
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC
from pathlib import Path
from typing import Annotated
from uuid import UUID

import jwt
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from fastapi import Depends, Header, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.exc import ArgumentError, InterfaceError, OperationalError
from sqlalchemy.exc import TimeoutError as PoolTimeoutError
from sqlalchemy.orm import Session

from persistguard.database import DatabaseConfigurationError, identity_engine
from persistguard.models import Organization, User

bearer = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class VerifiedIdentity:
    issuer: str
    subject: str
    local_user_id: UUID | None = None
    issued_at: int | float | None = None


@dataclass(frozen=True)
class LocalIdentity:
    subject: str
    user_id: UUID
    organization_id: UUID


@dataclass(frozen=True)
class AuthenticatedUser(LocalIdentity):
    role: str
    organization_active: bool
    platform_admin: bool = False
    home_organization_id: UUID | None = None


def verified_identity(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
) -> VerifiedIdentity:
    unauthorized = HTTPException(
        status_code=401,
        detail="Valid bearer token required",
        headers={"WWW-Authenticate": "Bearer"},
    )
    if credentials is None:
        import hmac

        from persistguard.browser_sessions import (
            BrowserSessions,
            StoreUnavailable,
            allowed_origin,
            session_cookie_name,
        )
        # An explicitly supplied malformed Authorization header cannot silently
        # fall back to a cookie identity.
        cookie_name = session_cookie_name()
        if request.headers.get("authorization") or not request.cookies.get(cookie_name):
            raise unauthorized
        try:
            record = BrowserSessions.configured().load(request.cookies.get(cookie_name))
            if record is None:
                raise unauthorized
            if request.method not in ("GET","HEAD","OPTIONS") and (
                not allowed_origin(request.headers.get("origin"))
                or not hmac.compare_digest(request.headers.get("x-csrf-token", "").encode("utf-8"), record["csrf"].encode("utf-8"))
            ):
                raise HTTPException(403,"Invalid browser request. Reload and try again.")
            return VerifiedIdentity(record["issuer"],record["subject"],UUID(record["user_id"]),record["created_at"])
        except (StoreUnavailable, KeyError, ValueError) as error:
            raise HTTPException(503,"Authentication unavailable") from error

    issuer = os.getenv("PERSISTGUARD_AUTH_ISSUER")
    audience = os.getenv("PERSISTGUARD_AUTH_AUDIENCE")
    key_file = os.getenv("PERSISTGUARD_AUTH_PUBLIC_KEY_FILE")
    unavailable = HTTPException(status_code=503, detail="Authentication unavailable")
    if not issuer or not audience or not key_file:
        raise unavailable

    try:
        key = load_pem_public_key(Path(key_file).read_bytes())
    except (OSError, ValueError, UnsupportedAlgorithm) as error:
        raise unavailable from error
    if not isinstance(key, RSAPublicKey) or key.key_size < 2048:
        raise unavailable

    try:
        claims = jwt.decode(
            credentials.credentials,
            key,
            algorithms=["RS256"],
            issuer=issuer,
            audience=audience,
            options={"require": ["exp", "iat", "iss", "aud", "sub"]},
        )
    except (jwt.InvalidTokenError, TypeError, OverflowError) as error:
        raise unauthorized from error

    subject = claims["sub"]
    if not isinstance(subject, str) or not subject.strip() or "\x00" in subject:
        raise unauthorized
    try:
        subject.encode("utf-8")
    except UnicodeError as error:
        raise unauthorized from error
    return VerifiedIdentity(issuer=issuer, subject=subject, issued_at=claims["iat"])


def database_session() -> Iterator[Session]:
    database_url = os.getenv("PERSISTGUARD_DATABASE_URL")
    unavailable = HTTPException(status_code=503, detail="Database temporarily unavailable. Retry the request.",
                                headers={"Retry-After": "5", "Cache-Control": "no-store"})
    if not database_url:
        raise unavailable

    try:
        with Session(identity_engine(database_url)) as session:
            yield session
    except (ArgumentError, OperationalError, InterfaceError, PoolTimeoutError, DatabaseConfigurationError) as error:
        raise unavailable from error


def linked_account(
    identity: Annotated[VerifiedIdentity, Depends(verified_identity)],
    session: Annotated[Session, Depends(database_session)],
    selected_tenant: Annotated[UUID | None, Header(alias="X-PersistGuard-Tenant")] = None,
) -> AuthenticatedUser:
    statement = (
        select(User.id, User.organization_id, User.role, User.platform_admin, User.is_active,
               User.auth_changed_at, Organization.status)
        .join(User.organization)
        .where(
            User.identity_issuer == identity.issuer,
            User.identity_subject == identity.subject,
        )
    )
    account = session.execute(statement).one_or_none()
    if account is None or (identity.local_user_id is not None and account.id != identity.local_user_id):
        raise HTTPException(status_code=403, detail="No active local account")
    changed_at = account.auth_changed_at
    if changed_at.tzinfo is None:
        changed_at = changed_at.replace(tzinfo=UTC)
    if not account.is_active or identity.issued_at is None or identity.issued_at < int(changed_at.timestamp()):
        raise HTTPException(status_code=403, detail="No active local account")
    organization_id, active = account.organization_id, account.status == "active"
    if selected_tenant is not None and selected_tenant != organization_id:
        if not active or account.role != "admin" or not account.platform_admin:
            raise HTTPException(status_code=403, detail="Tenant selection requires Platform Admin access")
        selected = session.get(Organization, selected_tenant)
        if selected is None:
            raise HTTPException(status_code=404, detail="Tenant not found")
        organization_id, active = selected.id, selected.status == "active"
    return AuthenticatedUser(identity.subject, account.id, organization_id, account.role, active,
                             account.platform_admin, account.organization_id)


def local_identity(user: Annotated[AuthenticatedUser, Depends(linked_account)]) -> AuthenticatedUser:
    if not user.organization_active:
        raise HTTPException(status_code=403, detail="No active local account")
    return user
