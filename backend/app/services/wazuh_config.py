"""Local, explicitly selected configuration for a Wazuh findings feed."""

import re
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.services.wazuh_time import preserve_utc_nanos


FIELD_NAME = r"^[a-zA-Z@_][a-zA-Z0-9_.@-]{0,127}$"


class WazuhConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, allow_inf_nan=False)

    endpoint: str
    source_key: str = Field(pattern=r"^wazuh-[a-z0-9][a-z0-9._-]{0,73}$")
    targets: tuple[str, ...] = Field(min_length=1, max_length=10)
    initial_from: str
    validation_until: str | None = None
    tie_breaker: str = Field(pattern=FIELD_NAME)
    timestamp_field: str = Field(default="@timestamp", pattern=FIELD_NAME)
    pagination_mode: Literal["search_after", "pit"] = "search_after"
    pit_keep_alive: str = Field(default="2m", pattern=r"^[1-9][0-9]{0,2}[smh]$")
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
                and "@" not in url.netloc and not re.search(r"[\x00-\x20\x7f\\?#%]", value)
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

    @field_validator("initial_from", "validation_until")
    @classmethod
    def validate_bound(cls, value: str | None) -> str | None:
        return preserve_utc_nanos(value) if value is not None else None

    @field_validator("pit_keep_alive")
    @classmethod
    def validate_keep_alive(cls, value: str) -> str:
        seconds = int(value[:-1]) * {"s": 1, "m": 60, "h": 3600}[value[-1]]
        if seconds > 900:
            raise ValueError("PIT keep-alive may not exceed 15 minutes")
        return value

    @model_validator(mode="after")
    def validate_fields(self):
        if self.timestamp_field == self.tie_breaker:
            raise ValueError("Timestamp and tie-breaker fields must differ")
        if self.pagination_mode == "pit" and self.tie_breaker != "_shard_doc":
            raise ValueError("PIT pagination requires _shard_doc as the tie-breaker")
        if self.pagination_mode == "search_after" and self.tie_breaker == "_shard_doc":
            raise ValueError("_shard_doc tie-breaker requires pagination_mode='pit'")
        if self.validation_until is not None and (
            self.pagination_mode != "pit" or self.validation_until <= self.initial_from
        ):
            raise ValueError("Fixed validation requires PIT and an end after the start")
        return self
