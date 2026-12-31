
from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel

from bankcloud.banking.auth import ACTIVE_SESSIONS


router = APIRouter(
    prefix="/accounts",
    tags=["Banking Accounts"],
)

security = HTTPBearer(auto_error=False)


# Simulated banking account records for the security lab.
DEMO_ACCOUNTS = {
    "TEST-ACC-001": {
        "account_id": "TEST-ACC-001",
        "account_holder": "Demo Customer",
        "account_type": "Savings",
        "balance": 50000.00,
        "currency": "INR",
        "status": "active",
    }
}


class AccountResponse(BaseModel):
    account_id: str
    account_holder: str
    account_type: str
    balance: float
    currency: str
    status: str


def get_authenticated_account(
    credentials: HTTPAuthorizationCredentials | None = Depends(security),
) -> str:
    if credentials is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication scheme.",
        )

    account_id = ACTIVE_SESSIONS.get(credentials.credentials)

    if account_id is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired access token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return account_id


@router.get("/me", response_model=AccountResponse)
def get_my_account(
    account_id: str = Depends(get_authenticated_account),
):
    account = DEMO_ACCOUNTS.get(account_id)

    if account is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Account not found.",
        )

    return account
