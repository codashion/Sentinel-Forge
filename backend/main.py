
from fastapi import FastAPI, HTTPException
from datetime import datetime, timezone
from sqlalchemy import text
from .database import engine
from .events import router as events_router

app = FastAPI(
    title="SentinelForge API",
    description="AI-Assisted SOC and Threat Detection Platform",
    version="0.1.0"
)

app.include_router(events_router)


@app.get("/")
def home():
    return {
        "message": "Welcome to SentinelForge",
        "status": "running"
    }


@app.get("/api/health")
def health_check():
    return {
        "status": "healthy",
        "application": "SentinelForge",
        "timestamp": datetime.now(timezone.utc).isoformat()
    }


@app.get("/api/database/health")
def database_health_check():
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))

        return {
            "status": "healthy",
            "database": "PostgreSQL",
            "connection": "successful",
            "timestamp": datetime.now(timezone.utc).isoformat()
        }

    except Exception as error:
        raise HTTPException(
            status_code=503,
            detail={
                "status": "unhealthy",
                "database": "PostgreSQL",
                "error": str(error)
            }
        )
