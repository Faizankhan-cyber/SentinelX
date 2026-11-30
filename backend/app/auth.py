"""JWT authentication, password hashing, and role-based access control dependencies."""

from datetime import datetime, timedelta, timezone
from functools import wraps
from typing import Any, Callable
import bcrypt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError, jwt
from sqlalchemy.orm import Session
from .config import settings
from .database import get_db
from .models import User

_BCRYPT_COMPAT_APPLIED = False


def _ensure_bcrypt_compat() -> None:
    """Keep passlib 1.7.4 compatible with bcrypt>=4.1/5.x without modifying site-packages."""
    global _BCRYPT_COMPAT_APPLIED
    if _BCRYPT_COMPAT_APPLIED:
        return

    if not hasattr(bcrypt, "__about__"):
        class _BcryptAbout:
            __version__ = getattr(bcrypt, "__version__", "4.0.0")

        bcrypt.__about__ = _BcryptAbout()  # type: ignore[attr-defined]

    orig_hashpw = bcrypt.hashpw
    if not getattr(orig_hashpw, "_sentinelx_compat", False):

        @wraps(orig_hashpw)
        def _safe_hashpw(password: bytes, salt: bytes) -> bytes:
            # bcrypt silently truncates at 72 bytes in older versions; bcrypt 5 raises ValueError.
            if isinstance(password, (bytes, bytearray)) and len(password) > 72:
                password = bytes(password[:72])
            return orig_hashpw(password, salt)

        _safe_hashpw._sentinelx_compat = True  # type: ignore[attr-defined]
        bcrypt.hashpw = _safe_hashpw

    _BCRYPT_COMPAT_APPLIED = True


_ensure_bcrypt_compat()

from passlib.context import CryptContext  # noqa: E402

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
bearer_scheme = HTTPBearer(auto_error=False)


def _truncate_bcrypt_secret(password: str) -> str:
    """Truncate password UTF-8 encoding to 72 bytes for bcrypt compatibility."""
    encoded = password.encode("utf-8")
    if len(encoded) <= 72:
        return password
    return encoded[:72].decode("utf-8", errors="ignore")


def hash_password(password: str) -> str:
    """Hash a plaintext password using bcrypt."""
    return pwd_context.hash(_truncate_bcrypt_secret(password))


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a plaintext password against its stored bcrypt hash."""
    if not plain_password or not hashed_password:
        return False
    return pwd_context.verify(_truncate_bcrypt_secret(plain_password), hashed_password)


def _create_token(
    user: User,
    token_type: str,
    expires_delta: timedelta,
) -> str:
    """Create a signed JWT token for the specified user and token type."""
    now = datetime.now(timezone.utc)
    payload: dict[str, Any] = {
        "sub": user.id,
        "email": user.email,
        "role": user.role,
        "type": token_type,
        "iat": int(now.timestamp()),
        "exp": int((now + expires_delta).timestamp()),
    }
    return jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)


def create_access_token(user: User, expires_delta: timedelta | None = None) -> str:
    """Create a short-lived JWT access token."""
    delta = expires_delta or timedelta(minutes=settings.access_token_expire_minutes)
    return _create_token(user, "access", delta)


def create_refresh_token(user: User, expires_delta: timedelta | None = None) -> str:
    """Create a long-lived JWT refresh token."""
    delta = expires_delta or timedelta(days=settings.refresh_token_expire_days)
    return _create_token(user, "refresh", delta)


def decode_token(token: str, expected_type: str = "access") -> dict[str, Any]:
    """Decode and validate a JWT token, enforcing token type and expiration."""
    auth_error = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or expired authentication token",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(
            token,
            settings.jwt_secret_key,
            algorithms=[settings.jwt_algorithm],
        )
    except JWTError as exc:
        raise auth_error from exc

    if payload.get("type") != expected_type or not payload.get("sub"):
        raise auth_error
    return payload


def authenticate_user(db: Session, email: str, password: str) -> User | None:
    """Look up an active user by email and verify password credentials."""
    normalized_email = email.strip().lower()
    user = db.query(User).filter(User.email == normalized_email).first()
    if not user or not user.is_active:
        return None
    if not verify_password(password, user.password_hash):
        return None
    return user


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    """FastAPI dependency returning the authenticated active user from a Bearer JWT."""
    if not credentials or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication credentials required",
            headers={"WWW-Authenticate": "Bearer"},
        )

    payload = decode_token(credentials.credentials, expected_type="access")
    user = db.query(User).filter(User.id == payload["sub"]).first()
    if not user or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account not found or inactive",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return user


def require_roles(*allowed_roles: str) -> Callable[[User], User]:
    """Build a FastAPI dependency enforcing role-based access control."""

    def _check_role(current_user: User = Depends(get_current_user)) -> User:
        if current_user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{current_user.role}' is not authorized for this action",
            )
        return current_user

    return _check_role


require_analyst_or_admin = require_roles("admin", "analyst")
require_admin = require_roles("admin")
