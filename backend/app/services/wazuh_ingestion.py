"""Ingest one bounded slice of a Wazuh findings feed into local SQLite."""

import hashlib
import json
import logging
from collections.abc import Callable
from datetime import datetime, timedelta, timezone

from sqlalchemy import update
from sqlalchemy.dialects.sqlite import insert
from sqlalchemy.engine import Engine
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.models import Alert, WazuhCheckpoint
from app.services.normalizer import normalize_alert
from app.services.wazuh_config import WazuhConfig
from app.services.wazuh_time import preserve_utc_nanos
from app.services.wazuh_transport import WazuhError, WazuhSearch

logger = logging.getLogger(__name__)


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
        preserve_utc_nanos(finding["original_timestamp"])
    except (ValueError, RecursionError):
        raise WazuhError("Indexer hit does not match the finding schema") from None
    # A source event can produce multiple findings. Use the indexed finding
    # identity and retain the source event ID in the original evidence.
    identity = json.dumps([index, document_id], separators=(",", ":")).encode()
    finding["event_id"] = "finding:" + hashlib.sha256(identity).hexdigest()
    return finding


def query_identity(config: WazuhConfig) -> str:
    fields = {"endpoint", "targets", "initial_from", "timestamp_field", "tie_breaker"}
    if config.pagination_mode != "search_after":
        fields.add("pagination_mode")
    if config.validation_until is not None:
        fields.add("validation_until")
    query = config.model_dump(include=fields, mode="json")
    # Preserve identities minted when the initial bound used six digits.
    if config.initial_from.endswith("000Z"):
        query["initial_from"] = config.initial_from[:-4] + "Z"
    return hashlib.sha256(json.dumps(query, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()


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
    checkpoint.revision += 1
    for name, value in state.items():
        setattr(checkpoint, name, value)
    return imported


def _window_start(config: WazuhConfig, completed_until: str | None) -> str:
    if completed_until is None or config.validation_until is not None:
        return config.initial_from
    completed = preserve_utc_nanos(completed_until)
    if completed <= config.initial_from:
        return config.initial_from
    # Overlap is measured in whole seconds. Shift that portion without
    # round-tripping the nine fractional digits through datetime.
    seconds = datetime.fromisoformat(completed[:19] + "Z")
    earliest = datetime.fromisoformat(config.initial_from[:19] + "Z")
    earlier = max(earliest, seconds - min(seconds - earliest, timedelta(seconds=config.overlap_seconds)))
    return max(config.initial_from, earlier.isoformat()[:19] + completed[19:])


def poll(engine: Engine, search: WazuhSearch, *, now: Callable[[], datetime] = utc_now) -> dict:
    cfg = search.config
    checkpoint = _get_checkpoint(engine, cfg)
    imported = duplicates = pages = 0
    completed = False
    pit_mode = cfg.pagination_mode == "pit"
    prior = preserve_utc_nanos(checkpoint.completed_until or cfg.initial_from)
    cutoff = preserve_utc_nanos(utc_text(now() - timedelta(seconds=cfg.safety_delay_seconds)))
    if cfg.validation_until and cfg.validation_until > cutoff:
        raise WazuhError("Validation window must end before the configured safety cutoff")
    end = preserve_utc_nanos(checkpoint.window_end) if checkpoint.window_end else cfg.validation_until or cutoff
    start = _window_start(cfg, checkpoint.completed_until)
    if checkpoint.window_start and (not pit_mode or checkpoint.pit_id):
        start = preserve_utc_nanos(checkpoint.window_start)

    if not checkpoint.window_end and not cfg.validation_until and end <= prior:
        return {"pages": pages, "imported": imported, "duplicates": duplicates,
                "window_completed": completed, **source_status(engine, cfg, now=now)}

    pit_id = checkpoint.pit_id if pit_mode else None
    if pit_mode and pit_id is None:
        pit_id = search.open_pit()
        try:
            _store_page(engine, checkpoint, [], utc_text(now()), pit_id=pit_id,
                        cursor=None, window_start=start, window_end=end)
        except BaseException:
            search.close_pit(pit_id)
            raise
    try:
        for _ in range(cfg.max_pages):
            hits = (search.pit_page(pit_id, start, end, checkpoint.cursor) if pit_id
                    else search.page(start, end, checkpoint.cursor))
            findings = [normalize_finding(hit) for hit in hits]
            completed = len(hits) < cfg.page_size
            timestamp = utc_text(now())
            newest = max(
                (preserve_utc_nanos(row["original_timestamp"]) for row in findings), default="",
            )
            previous_newest = (
                preserve_utc_nanos(checkpoint.newest_finding_at) if checkpoint.newest_finding_at else ""
            )
            count = _store_page(
                engine, checkpoint, findings, timestamp,
                window_start=None if completed else start,
                window_end=None if completed else end,
                pit_id=None if completed else pit_id,
                cursor=None if completed else hits[-1]["sort"],
                completed_until=end if completed else checkpoint.completed_until,
                last_success_at=timestamp if completed else checkpoint.last_success_at,
                newest_finding_at=max(previous_newest, newest) or None,
            )
            imported += count
            duplicates += len(findings) - count
            pages += 1
            if completed:
                break
    except BaseException:
        if pit_id:
            try:
                _store_page(engine, checkpoint, [], utc_text(now()), pit_id=None, cursor=None)
            except (SQLAlchemyError, WazuhError):
                # A competing poll may own this PIT. Leave that lease intact.
                logger.warning("Could not release the saved PIT checkpoint")
            else:
                search.close_pit(pit_id)
        raise
    if completed and pit_id:
        search.close_pit(pit_id)

    return {"pages": pages, "imported": imported, "duplicates": duplicates,
            "window_completed": completed, **source_status(engine, cfg, now=now)}
