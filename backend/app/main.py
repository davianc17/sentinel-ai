import logging
from contextlib import asynccontextmanager
from pathlib import Path
from fastapi import FastAPI
from sqlalchemy import text
from app.config import configure_logging, load_settings
from app.routers.alerts import router as alerts_router
from app.database import engine
from app.migrations import SCHEMA_VERSION, migrate
from app.routers.alert_queries import router as alert_queries_router
from app.routers.correlations import router as correlations_router
from app.routers.investigations import router as investigations_router
import httpx
from app.services.analyzer import (
    OLLAMA_BASE_URL,
    OLLAMA_MODEL,
    AI_PROVIDER,
    validate_local_ollama_url,
)

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    configure_logging(load_settings().log_level)
    database_path = engine.url.database
    if database_path and database_path != ":memory:":
        Path(database_path).parent.mkdir(parents=True, exist_ok=True)
    migrate(engine)
    logger.info("Database schema ready (version=%s)", SCHEMA_VERSION)
    yield


app = FastAPI(
    title="Sentinel AI",
    description="AI-powered security operations and incident triage platform",
    version="0.1.0",
    lifespan=lifespan
)
app.include_router(alerts_router)
app.include_router(investigations_router)
app.include_router(alert_queries_router)
app.include_router(correlations_router)


@app.get("/")
def root():
    return {
        "application": "Sentinel AI",
        "version": "0.1.0",
        "status": "online"
    }


@app.get("/health")
def health_check():
    with engine.connect() as connection:
        connection.execute(text("SELECT 1"))

    return {
        "status": "healthy",
        "database": "connected"
    }


@app.get("/health/ai")
def ai_health():
    result = {
        "provider": AI_PROVIDER,
        "model": OLLAMA_MODEL,
        "status": "offline",
        "model_available": False,
    }

    if AI_PROVIDER != "ollama":
        result["status"] = "unsupported"
        return result

    try:
        validate_local_ollama_url()
        with httpx.Client(
            timeout=5,
            trust_env=False,
            follow_redirects=False,
        ) as client:
            response = client.get(
                f"{OLLAMA_BASE_URL.rstrip('/')}/api/tags"
            )
            response.raise_for_status()

        models = response.json().get("models", [])

        result["model_available"] = any(
            model.get("name") == OLLAMA_MODEL
            for model in models
        )

        result["status"] = (
            "ready"
            if result["model_available"]
            else "model_missing"
        )

    except (httpx.HTTPError, ValueError):
        pass

    return result
