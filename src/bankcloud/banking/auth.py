
import hashlib
import hmac
import secrets

from fastapi import APIRouter, HTTPException, status, Request
from pydantic import BaseModel, Field

from bankcloud.banking.telemetry import emit_auth_event


router = APIRouter(
    prefix="/auth",
    tags=["Banking Authentication"],
)


def hash_password(password: str, salt: bytes | None = None) -> tuple[bytes, bytes]:
    """Hash a password using PBKDF2-HMAC-SHA256."""
    if salt is None:
        salt = secrets.token_bytes(16)

    password_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        600_000,
    )

    return salt, password_hash


_demo_salt, _demo_hash = hash_password("LabBank#2026")

DEMO_USERS = {
    "customer001": {
        "account_id": "TEST-ACC-001",
        "salt": _demo_salt,
        "password_hash": _demo_hash,
    }
}

ACTIVE_SESSIONS: dict[str, str] = {}


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=100)
    password: str = Field(min_length=1, max_length=128)


class LoginResponse(BaseModel):
    message: str
    account_id: str
    access_token: str
    token_type: str = "bearer"


@router.post("/login", response_model=LoginResponse)
def login(credentials: LoginRequest, request: Request):
    user = DEMO_USERS.get(credentials.username)

    source_ip = (
        request.client.host
        if request.client
        else "unknown"
    )

    if user is None:
        emit_auth_event(
            event_type="login_failed",
            account_id=None,
            source_ip=source_ip,
            description="Login failed: unknown username.",
            severity="medium",
        )

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
        )

    _, submitted_hash = hash_password(
        credentials.password,
        user["salt"],
    )

    if not hmac.compare_digest(
        submitted_hash,
        user["password_hash"],
    ):
        emit_auth_event(
            event_type="login_failed",
            account_id=user["account_id"],
            source_ip=source_ip,
            description="Login failed: incorrect password.",
            severity="medium",
        )

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
        )

    access_token = secrets.token_urlsafe(32)
    ACTIVE_SESSIONS[access_token] = user["account_id"]

    emit_auth_event(
        event_type="login_success",
        account_id=user["account_id"],
        source_ip=source_ip,
        description="Customer authentication successful.",
        severity="low",
    )

    return LoginResponse(
        message="Authentication successful.",
        account_id=user["account_id"],
        access_token=access_token,
    )

