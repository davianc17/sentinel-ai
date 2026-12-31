"""Typed runtime configuration and sanitized logging setup."""

import logging
import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

BACKEND_DIR = Path(__file__).resolve().parent.parent
ENV_FILE = BACKEND_DIR / ".env"
VALID_LOG_LEVELS = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}


@dataclass(frozen=True)
class Settings:
    ai_provider: str
    ollama_base_url: str
    ollama_model: str
    ollama_timeout: str
    log_level: str
    allow_docker_host_ollama: bool = False


def load_settings(*, env_file: Path | None = ENV_FILE) -> Settings:
    if env_file is not None:
        load_dotenv(env_file)
    level = os.getenv("SENTINEL_LOG_LEVEL", "INFO").upper().strip()
    if level not in VALID_LOG_LEVELS:
        level = "INFO"
    return Settings(
        ai_provider=os.getenv("AI_PROVIDER", "ollama"),
        ollama_base_url=os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434"),
        ollama_model=os.getenv("OLLAMA_MODEL", "qwen3:8b"),
        ollama_timeout=os.getenv("OLLAMA_TIMEOUT", "180"),
        log_level=level,
        allow_docker_host_ollama=(
            os.getenv("SENTINEL_ALLOW_DOCKER_HOST_OLLAMA", "").strip().lower() == "true"
        ),
    )


def configure_logging(level: str = "INFO") -> None:
    resolved = level.upper().strip()
    if resolved not in VALID_LOG_LEVELS:
        resolved = "INFO"
    root = logging.getLogger("app")
    if not root.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
        root.addHandler(handler)
    root.setLevel(resolved)
    root.propagate = False
