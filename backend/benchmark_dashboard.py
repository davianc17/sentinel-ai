"""Compare dashboard query paths using generated rows in isolated SQLite."""

import argparse
import json
import os
import platform
import sqlite3
from collections import Counter
from datetime import datetime, timedelta, timezone
from importlib.metadata import version
from statistics import median
from time import perf_counter

from sqlalchemy import create_engine, event, insert, select
from sqlalchemy.orm import Session

from app.migrations import migrate
from app.models import Alert, Investigation
from app.routers.alert_queries import dashboard
from app.routers.alerts import get_investigations


def seed(engine, size):
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    severities = ("low", "medium", "high", "critical")
    alerts = []
    investigations = []
    for index in range(size):
        timestamp = (start + timedelta(seconds=index)).isoformat(timespec="microseconds")
        severity = severities[index % len(severities)]
        alerts.append({
            "id": index + 1, "event_id": f"event-{index}", "timestamp": timestamp,
            "normalized_timestamp": timestamp, "original_timestamp": timestamp,
            "severity": severity, "original_severity": severity, "origin": "synthetic",
            "source_key": "benchmark", "title": "Generated finding",
            "agent_name": f"fixture-{index % 25}", "status": "new",
            "raw_data": {"message": "synthetic test evidence " * 40},
        })
        if index % 4 == 0:
            investigations.append({
                "alert_id": index + 1, "provider": "fixture", "model": "fixture",
                "duration_seconds": 0, "analysis": {"summary": "Generated assessment"},
                "created_at": start,
            })
    with engine.begin() as connection:
        connection.execute(insert(Alert), alerts)
        connection.execute(insert(Investigation), investigations)


def legacy_metrics(engine):
    # Reconstruct the query shape at 26164a6 on the same schema and seed.
    with Session(engine) as session:
        alerts = session.scalars(select(Alert).order_by(Alert.timestamp.desc())).all()
    investigated = 0
    for alert in alerts:
        with Session(engine) as session:
            investigated += bool(get_investigations(alert.id, db=session))
    return (
        len(alerts), investigated, len({alert.agent_name for alert in alerts}),
        Counter(alert.severity for alert in alerts), [alert.id for alert in alerts[:5]],
    )


def current_metrics(engine):
    with Session(engine) as session:
        result = dashboard(db=session)
        return (
            result["total_alerts"], result["investigated_alerts"], result["observed_assets"],
            result["severity_counts"], [alert.id for alert in result["recent_alerts"]],
        )


def summarize(samples):
    return {
        "sql_selects": sorted({queries for queries, _ in samples}),
        "median_ms": round(median(elapsed for _, elapsed in samples), 3),
        "min_ms": round(min(elapsed for _, elapsed in samples), 3),
        "max_ms": round(max(elapsed for _, elapsed in samples), 3),
        "samples_ms": [round(elapsed, 3) for _, elapsed in samples],
    }


def measure(size, runs, warmups):
    engine = create_engine("sqlite://")
    try:
        migrate(engine)
        seed(engine, size)
        selects = 0

        @event.listens_for(engine, "before_cursor_execute")
        def count_selects(_connection, _cursor, statement, *_):
            nonlocal selects
            selects += statement.lstrip().upper().startswith("SELECT")

        paths = {"baseline": legacy_metrics, "current": current_metrics}
        samples = {name: [] for name in paths}
        for index in range(warmups + runs):
            results = {}
            order = tuple(paths) if index % 2 == 0 else tuple(reversed(paths))
            for name in order:
                selects = 0
                start = perf_counter()
                results[name] = paths[name](engine)
                elapsed_ms = (perf_counter() - start) * 1000
                if index >= warmups:
                    samples[name].append((selects, elapsed_ms))
            if results["baseline"] != results["current"]:
                raise RuntimeError("Dashboard metrics did not match the baseline")
        return {
            "alerts": size,
            "investigations": (size + 3) // 4,
            "assets": min(size, 25),
            **{name: summarize(values) for name, values in samples.items()},
        }
    finally:
        engine.dispose()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sizes", nargs="+", type=int, default=[100, 1000, 5000])
    parser.add_argument("--runs", type=int, default=7)
    parser.add_argument("--warmups", type=int, default=2)
    args = parser.parse_args()
    if min(args.sizes) < 1 or args.runs < 2 or args.warmups < 0:
        parser.error("Use positive dataset sizes, at least two runs, and nonnegative warmups")
    print(json.dumps({
        "environment": {
            "platform": platform.platform(), "python": platform.python_version(),
            "logical_cpus": os.cpu_count(), "sqlite": sqlite3.sqlite_version,
            "sqlalchemy": version("sqlalchemy"),
        },
        "runs_per_path": args.runs,
        "warmups_per_path": args.warmups,
        "datasets": [measure(size, args.runs, args.warmups) for size in args.sizes],
    }, indent=2))


if __name__ == "__main__":
    main()
