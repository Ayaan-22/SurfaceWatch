from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.database import get_db
from app.config import get_settings
from app.models import Project, User
from app.services.security import account_email_allowed, decode_access_token

bearer_scheme = HTTPBearer(auto_error=False)
DbSession = Annotated[Session, Depends(get_db)]


def get_current_user(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)],
    db: DbSession,
) -> User:
    cookie_token = request.cookies.get("surfacewatch_session")
    token = credentials.credentials if credentials is not None else cookie_token
    if token is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required.")
    if credentials is None:
        settings = get_settings()
        origin = request.headers.get("origin")
        if (
            request.headers.get("x-surfacewatch-request") != "1"
            or origin not in settings.cors_origins
        ):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid request origin.")
    try:
        payload = decode_access_token(token)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc

    user = db.get(User, payload.get("sub"))
    if (
        user is None
        or not user.is_active
        or not account_email_allowed(user.email, user.token_version)
        or payload.get("ver", 0) != user.token_version
    ):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found or inactive.")
    return user


CurrentUser = Annotated[User, Depends(get_current_user)]


def get_owned_project(project_id: str, db: DbSession, current_user: CurrentUser) -> Project:
    project = db.get(Project, project_id)
    if project is None or project.owner_id != current_user.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found.")
    return project
