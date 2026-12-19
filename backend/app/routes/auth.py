import ipaddress
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, HTTPException, Request, Response, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import AuditLog, User
from app.routes.deps import CurrentUser, DbSession
from app.schemas.auth import LoginRequest, RegisterRequest, TokenResponse, UserRead
from app.schemas.common import MessageResponse
from app.services.audit import record_audit
from app.services.security import account_email_allowed, create_access_token, hash_password, verify_password

router = APIRouter(prefix="/auth", tags=["auth"])


def _client_ip(request: Request) -> str:
    peer = request.client.host if request.client else "unknown"
    settings = get_settings()
    try:
        peer_address = ipaddress.ip_address(peer)
    except ValueError:
        return peer
    try:
        trusted = [ipaddress.ip_network(value, strict=False) for value in settings.trusted_proxy_ips]
    except ValueError:
        return peer
    if not any(peer_address in network for network in trusted):
        return peer

    forwarded = request.headers.get("x-forwarded-for", "")
    chain: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for value in forwarded.split(","):
        try:
            chain.append(ipaddress.ip_address(value.strip()))
        except ValueError:
            return peer
    for address in reversed(chain):
        if not any(address in network for network in trusted):
            return str(address)
    return str(chain[0]) if chain else peer


def _auth_event_count(
    db: Session,
    actions: tuple[str, ...],
    *,
    email: str | None = None,
    ip_address: str | None = None,
) -> int:
    statement = select(func.count()).select_from(AuditLog).where(
        AuditLog.action.in_(actions),
        AuditLog.created_at >= datetime.now(timezone.utc) - timedelta(minutes=5),
    )
    if email is not None:
        statement = statement.where(AuditLog.metadata_json["email"].as_string() == email)
    if ip_address is not None:
        statement = statement.where(AuditLog.ip_address == ip_address)
    return int(db.scalar(statement) or 0)


def _enforce_auth_limits(db: Session, *, email: str, ip_address: str, registering: bool) -> None:
    if registering:
        email_attempts = _auth_event_count(db, ("auth.registered", "auth.register_conflict"), email=email)
        ip_attempts = _auth_event_count(db, ("auth.registered", "auth.register_conflict"), ip_address=ip_address)
        if email_attempts >= 3 or ip_attempts >= 20:
            raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail="Too many registration attempts. Try again later.")
        return
    if _auth_event_count(db, ("auth.login_failed",), email=email) >= 8:
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail="Too many login attempts. Try again later.")


@router.post("/register", response_model=UserRead, status_code=status.HTTP_201_CREATED)
def register(payload: RegisterRequest, request: Request, db: DbSession) -> User:
    if not account_email_allowed(payload.email):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Email is reserved for development.")
    ip_address = _client_ip(request)
    _enforce_auth_limits(db, email=payload.email.lower(), ip_address=ip_address, registering=True)
    existing = db.scalar(select(User).where(User.email == payload.email.lower()))
    if existing:
        record_audit(db, "auth.register_conflict", None, "user", existing.id, ip_address, {"email": payload.email.lower()})
        db.commit()
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Email is already registered.")

    user = User(
        email=payload.email.lower(),
        full_name=payload.full_name.strip(),
        hashed_password=hash_password(payload.password),
    )
    db.add(user)
    db.flush()
    record_audit(db, "auth.registered", user.id, "user", user.id, ip_address, {"email": user.email})
    db.commit()
    db.refresh(user)
    return user


@router.post("/login", response_model=TokenResponse | MessageResponse)
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: DbSession,
) -> TokenResponse | MessageResponse:
    ip_address = _client_ip(request)
    _enforce_auth_limits(db, email=payload.email.lower(), ip_address=ip_address, registering=False)
    user = db.scalar(select(User).where(User.email == payload.email.lower()))
    if user is None or not user.is_active or not account_email_allowed(user.email, user.token_version) or not verify_password(
        payload.password, user.hashed_password
    ):
        record_audit(db, "auth.login_failed", user.id if user else None, "user", user.id if user else None, ip_address, {"email": payload.email.lower()})
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password.")
    record_audit(db, "auth.login_success", user.id, "user", user.id, ip_address)
    db.commit()
    settings = get_settings()
    access_token = create_access_token(user.id, {"role": user.role, "ver": user.token_version})
    response.set_cookie(
        key="surfacewatch_session",
        value=access_token,
        max_age=settings.access_token_expire_minutes * 60,
        httponly=True,
        secure=settings.environment == "production",
        samesite="none" if settings.environment == "production" else "lax",
        path=settings.api_prefix,
    )
    if request.headers.get("x-surfacewatch-request") != "1":
        return TokenResponse(access_token=access_token)
    return MessageResponse(message="Signed in.")


@router.post("/logout", response_model=MessageResponse)
def logout(response: Response, current_user: CurrentUser, db: DbSession) -> MessageResponse:
    settings = get_settings()
    current_user.token_version += 1
    db.commit()
    response.delete_cookie(
        key="surfacewatch_session",
        httponly=True,
        secure=settings.environment == "production",
        samesite="none" if settings.environment == "production" else "lax",
        path=settings.api_prefix,
    )
    return MessageResponse(message="Signed out.")


@router.get("/me", response_model=UserRead)
def me(current_user: CurrentUser) -> User:
    return current_user
