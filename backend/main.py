
from sqlalchemy.orm import Session

from backend.database import engine, SessionLocal
from backend.models import SecurityEvent
from backend.ingestion.csv_ingestion import ingest_csv_file

app = FastAPI(
    title="SentinelForge API",
    description="AI-Assisted SOC and Threat Detection Platform",
    version="0.1.0"
)


# Database session dependency
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@app.get("/health")
def basic_health_check():
    return {"status": "healthy"}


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

    except Exception:
        raise HTTPException(
            status_code=503,
            detail={
                "status": "unhealthy",
                "database": "PostgreSQL",
                "error": "Database connection failed."
            }
        )


# CSV event ingestion
@app.post("/api/events/csv")
async def upload_csv_events(
    file: UploadFile = File(...),
    db: Session = Depends(get_db)
):
    if not file.filename or not file.filename.lower().endswith(".csv"):
        raise HTTPException(
            status_code=400,
            detail="Please upload a CSV file."
        )

    try:
        content = await file.read(5 * 1024 * 1024 + 1)

        result = ingest_csv_file(content, db)

        return {
            "message": "CSV ingestion completed.",
            **result
        }

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error)
        )

    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="CSV ingestion failed due to a server error."
        )

    finally:
        await file.close()


# Retrieve persisted security events
@app.get("/api/events")
def get_security_events(
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db)
):
    events = (
        db.query(SecurityEvent)
        .order_by(SecurityEvent.id.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )

    return {
        "count": len(events),
        "events": [
            {
                "id": event.id,
                "source_id": event.source_id,
                "event_type": event.event_type,
                "source_ip": event.source_ip,
                "destination_ip": event.destination_ip,
                "username": event.username,
                "raw_log": event.raw_log,
                "event_metadata": event.event_metadata,
                "timestamp": (
                    event.timestamp.isoformat()
                    if event.timestamp else None
                )
            }
            for event in events
        ]
    }
