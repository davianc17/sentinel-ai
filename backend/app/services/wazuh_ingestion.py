"""Ingest one bounded slice of a Wazuh findings feed into local SQLite."""

import hashlib
import json
from collections.abc import Callable
from datetime import datetime, timedelta, timezone

from sqlalchemy import update
from sqlalchemy.dialects.sqlite import insert
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.models import Alert, WazuhCheckpoint
from app.services.normalizer import normalize_alert, normalize_timestamp
from app.services.wazuh_config import WazuhConfig
from app.services.wazuh_transport import WazuhError, WazuhSearch


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_text(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def normalize_finding(hit: dict) -> dict:
    index = hit.get("_index")
    document_id = hit.get("_id")
    if (
        not isinstance(hit.get("_source"), dict)
        or not all(isinstance(value, str) and value.strip() for value in (index, document_id))
    ):
        raise WazuhError("Indexer hit is missing its finding identity or source")
    try:
        finding = normalize_alert(hit)
    except (ValueError, RecursionError):
        raise WazuhError("Indexer hit does not match the finding schema") from None
    # A source event can produce multiple findings. Keep its event ID in
    # the original evidence and deduplicate on the indexed finding instead.
    identity = json.dumps([index, document_id], separators=(",", ":")).encode()
    finding["event_id"] = "finding:" + hashlib.sha256(identity).hexdigest()
    return finding


def query_identity(config: WazuhConfig) -> str:
    query = config.model_dump_json(include={
        "endpoint", "targets", "initial_from", "timestamp_field", "tie_breaker",
    })
    return hashlib.sha256(query.encode()).hexdigest()


def source_status(
    engine: Engine, config: WazuhConfig, *, now: Callable[[], datetime] = utc_now,
) -> dict:
    with Session(engine) as db:
        checkpoint = db.get(WazuhCheckpoint, config.source_key)
        if checkpoint and checkpoint.query_identity != query_identity(config):
            raise WazuhError("Source key is already bound to a different query")
        last_success = checkpoint.last_success_at if checkpoint else None
        return {
            "source_key": config.source_key,
            "freshness": (
                "never_completed" if last_success is None else
                "stale" if now() - datetime.fromisoformat(last_success) >= timedelta(
                    seconds=config.stale_after_seconds
                ) else "fresh"
            ),
            "last_success_at": last_success,
            "newest_finding_at": checkpoint.newest_finding_at if checkpoint else None,
            "completed_until": checkpoint.completed_until if checkpoint else None,
            "window_in_progress": bool(checkpoint and checkpoint.window_end),
        }


def _get_checkpoint(engine: Engine, config: WazuhConfig) -> WazuhCheckpoint:
    identity = query_identity(config)
    with Session(engine, expire_on_commit=False) as db, db.begin():
        db.execute(insert(WazuhCheckpoint).values(
            source_key=config.source_key, query_identity=identity
        ).on_conflict_do_nothing(index_elements=[WazuhCheckpoint.source_key]))
        checkpoint = db.get(WazuhCheckpoint, config.source_key)
        if checkpoint.query_identity != identity:
            raise WazuhError("Source key is already bound to a different query")
        return checkpoint


def _store_page(
    engine: Engine, checkpoint: WazuhCheckpoint, findings: list[dict], imported_at: str, **state,
) -> int:
    imported = 0
    with Session(engine) as db, db.begin():
        changed = db.execute(update(WazuhCheckpoint).where(
            WazuhCheckpoint.source_key == checkpoint.source_key,
            WazuhCheckpoint.revision == checkpoint.revision,
        ).values(revision=checkpoint.revision + 1, **state))
        if changed.rowcount != 1:
            raise WazuhError("Source checkpoint changed during polling; rerun the poll")
        for finding in findings:
            statement = insert(Alert).values(
                **finding, origin="operational", source_key=checkpoint.source_key,
                imported_at=imported_at,
            ).on_conflict_do_nothing(index_elements=[Alert.origin, Alert.source_key, Alert.event_id])
            imported += db.execute(statement).rowcount
    return imported


def poll(engine: Engine, search: WazuhSearch, *, now: Callable[[], datetime] = utc_now) -> dict:
    cfg = search.config
    checkpoint = _get_checkpoint(engine, cfg)
    imported = duplicates = pages = 0
    completed = False
    if checkpoint.window_end:
        start, end = checkpoint.window_start, checkpoint.window_end
    else:
        initial = datetime.fromisoformat(cfg.initial_from)
        previous = datetime.fromisoformat(checkpoint.completed_until or cfg.initial_from)
        overlap = min(previous - initial, timedelta(seconds=cfg.overlap_seconds))
        start = utc_text(previous - overlap)
        end = utc_text(now() - timedelta(seconds=cfg.safety_delay_seconds))
        if end <= utc_text(previous):
            return {"pages": pages, "imported": imported, "duplicates": duplicates,
                    "window_completed": completed, **source_status(engine, cfg, now=now)}

    for _ in range(cfg.max_pages):
        hits = search.page(start, end, checkpoint.cursor)
        findings = [normalize_finding(hit) for hit in hits]
        completed = len(hits) < cfg.page_size
        timestamp = utc_text(now())
        newest = max(
            (row["normalized_timestamp"] for row in findings),
            default="",
        )
        state = {
            "window_start": None if completed else start,
            "window_end": None if completed else end,
            "cursor": None if completed else hits[-1]["sort"],
            "completed_until": end if completed else checkpoint.completed_until,
            "last_success_at": timestamp if completed else checkpoint.last_success_at,
            "newest_finding_at": max(checkpoint.newest_finding_at or "", newest) or None,
        }
        count = _store_page(engine, checkpoint, findings, timestamp, **state)
        imported += count
        duplicates += len(findings) - count
        pages += 1
        if completed:
            break
        checkpoint.revision += 1
        for name, value in state.items():
            setattr(checkpoint, name, value)

    return {"pages": pages, "imported": imported, "duplicates": duplicates,
            "window_completed": completed, **source_status(engine, cfg, now=now)}
