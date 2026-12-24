from contextlib import asynccontextmanager
from fastapi import FastAPI
from sqlalchemy import text
from app.routers.alerts import router as alerts_router
from app.database import Base, engine
from app import models
from app.routers.investigations import router as investigations_router
import httpx
from app.services.analyzer import (
    OLLAMA_BASE_URL,
    OLLAMA_MODEL,
    AI_PROVIDER,
)

@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(bind=engine)
    yield


app = FastAPI(
    title="Sentinel AI",
    description="AI-powered security operations and incident triage platform",
    version="0.1.0",
    lifespan=lifespan
)
app.include_router(alerts_router)
app.include_router(investigations_router)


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
        with httpx.Client(
            timeout=5,
            trust_env=False
        ) as client:
            response = client.get(
                f"{OLLAMA_BASE_URL}/api/tags"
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
