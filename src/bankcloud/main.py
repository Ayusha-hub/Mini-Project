from fastapi import FastAPI

from bankcloud.core.config import settings
from bankcloud.api.events import router as events_router
from bankcloud.api.alerts import router as alerts_router

app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description="Security and infrastructure threat detection for simulated banking cloud environments.",
)


app.include_router(events_router)
app.include_router(alerts_router)

@app.get("/")
def root():
    return {
        "application": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "status": "running",
    }


@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "service": "banking-cloud-security-monitor",
    }
