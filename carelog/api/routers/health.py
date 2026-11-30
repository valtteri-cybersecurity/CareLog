import psycopg
from fastapi import APIRouter
from fastapi.responses import JSONResponse

from carelog.database.postgres_connection import get_postgres_connection

router = APIRouter()

@router.get("/health")
def health():
    return {"status": "ok"}

@router.get("/ready")
def ready():
    try:
        with get_postgres_connection() as connection:
            with connection.cursor() as cursor:
                cursor.execute("SELECT 1")
                cursor.fetchone()

    except (psycopg.Error, OSError, ValueError):
        return JSONResponse(
            status_code=503,
            content={"status": "not_ready"}
        )

    return {"status": "ready"}