
from fastapi import FastAPI

from bankcloud.banking.auth import router as auth_router
from bankcloud.banking.accounts import router as accounts_router


app = FastAPI(
    title="Banking Application - Security Lab",
    version="0.1.0",
    description="Simulated banking application for controlled cybersecurity testing.",
)

app.include_router(auth_router)
app.include_router(accounts_router)


@app.get("/")
def root():
    return {
        "application": "Banking Application",
        "status": "running",
    }


@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "service": "banking-application",
    }
