"""Local, explicitly selected configuration for a Wazuh findings feed."""

import re
from pathlib import Path
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.services.normalizer import normalize_timestamp


FIELD_NAME = r"^[a-zA-Z@][a-zA-Z0-9_.@-]{0,127}$"


class WazuhConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, allow_inf_nan=False)

    endpoint: str
    source_key: str = Field(pattern=r"^wazuh-[a-z0-9][a-z0-9._-]{0,73}$")
    targets: tuple[str, ...] = Field(min_length=1, max_length=10)
    initial_from: str
    tie_breaker: str = Field(pattern=FIELD_NAME)
    timestamp_field: str = Field(default="@timestamp", pattern=FIELD_NAME)
    ca_file: Path | None = None
    page_size: int = Field(default=100, ge=1, le=500)
    max_pages: int = Field(default=10, ge=1, le=100)
    max_response_bytes: int = Field(default=5 * 1024 * 1024, ge=1024, le=10 * 1024 * 1024)
    timeout_seconds: float = Field(default=10, gt=0, le=60)
    retries: int = Field(default=2, ge=0, le=4)
    max_backoff_seconds: float = Field(default=15, ge=1, le=60)
    overlap_seconds: int = Field(default=120, ge=0, le=86400)
    safety_delay_seconds: int = Field(default=30, ge=0, le=3600)
    stale_after_seconds: int = Field(default=600, ge=1, le=86400)

    @field_validator("endpoint")
    @classmethod
    def validate_endpoint(cls, value: str) -> str:
        try:
            url = urlsplit(value)
            host = url.hostname
            if (
                url.scheme == "https" and host and url.port != 0
                and url.path in ("", "/") and not url.username and url.password is None
                and "@" not in url.netloc and not re.search(r"[\s\\?#%]", value)
            ):
                return f"https://{url.netloc.lower()}"
        except ValueError:
            pass
        raise ValueError("Endpoint must be an HTTPS origin without credentials or a path")

    @field_validator("targets")
    @classmethod
    def validate_targets(cls, targets: tuple[str, ...]) -> tuple[str, ...]:
        for target in targets:
            if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,126}\*?", target) or target == "all":
                raise ValueError("Use explicit index names or scoped trailing wildcards")
        if len(set(targets)) != len(targets):
            raise ValueError("Index targets must be distinct")
        return tuple(sorted(targets))

    @field_validator("initial_from")
    @classmethod
    def validate_start(cls, value: str) -> str:
        return normalize_timestamp(value)

    @model_validator(mode="after")
    def validate_fields(self):
        if self.timestamp_field == self.tie_breaker:
            raise ValueError("Timestamp and tie-breaker fields must differ")
        return self
