"""Measure local ASGI latency and ingestion with generated telemetry."""

import argparse
import json
import math
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from threading import Barrier
from time import perf_counter
from unittest.mock import patch

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, delete
from sqlalchemy.orm import Session

from app.database import get_db
from app.main import app
from app.models import Alert
from benchmark_dashboard import seed

BATCH_SIZE = 100
WORKERS = 4
SAMPLE = json.loads(
    (Path(__file__).resolve().parents[1] / "samples" / "example-alerts.json")
    .read_text(encoding="utf-8-sig")
)[0]


def stats(samples):
    ordered = sorted(samples)
    return {
        "samples": len(ordered),
        "median_ms": round(median(ordered), 3),
        "p95_ms": round(ordered[math.ceil(len(ordered) * 0.95) - 1], 3),
    }


def measure(engine, client, size, runs, warmups):
    seed(engine, size)
    batch = []
    for index in range(BATCH_SIZE):
        document = deepcopy(SAMPLE)
        document["wazuh"]["event"]["id"] = f"benchmark-{index}"
        batch.append(document)
    encoded = json.dumps(batch).encode()
    duplicate = json.dumps(batch[:1]).encode()

    def request(method, route, **kwargs):
        start = perf_counter()
        response = client.request(method, route, **kwargs)
        elapsed = (perf_counter() - start) * 1000
        response.raise_for_status()
        return elapsed, response.json()

    def submit(content, source):
        return request(
            "POST", "/api/alerts/import",
            params={"source_key": source, "origin": "synthetic"},
            headers={"Content-Type": "application/json"}, content=content,
        )

    samples = {name: [] for name in ("dashboard", "alert_page", "batch", "duplicate")}
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        for iteration in range(warmups + runs):
            elapsed_dashboard, dashboard_result = request("GET", "/api/dashboard")
            elapsed_page, page = request("GET", "/api/alert-page")
            elapsed_batch, imported = submit(encoded, "benchmark-batch")
            barrier = Barrier(WORKERS, timeout=10)

            def replay():
                barrier.wait()
                return submit(duplicate, "benchmark-replay")

            replays = list(pool.map(lambda _: replay(), range(WORKERS)))
            if not (
                dashboard_result["total_alerts"] == size
                and len(page["items"]) == min(50, size)
                and imported == {"imported": BATCH_SIZE, "duplicates": 0, "failed": 0, "errors": []}
                and sorted(result["imported"] for _, result in replays) == [0] * (WORKERS - 1) + [1]
                and sum(result["duplicates"] for _, result in replays) == WORKERS - 1
                and all(result["failed"] == 0 for _, result in replays)
            ):
                raise RuntimeError("A benchmark request produced unexpected results")
            if iteration >= warmups:
                samples["dashboard"].append(elapsed_dashboard)
                samples["alert_page"].append(elapsed_page)
                samples["batch"].append(elapsed_batch)
                samples["duplicate"].extend(elapsed for elapsed, _ in replays)
            with engine.begin() as connection:
                connection.execute(delete(Alert).where(Alert.source_key.in_(
                    ["benchmark-batch", "benchmark-replay"]
                )))

    return {
        "seed_alerts": size,
        **{name: stats(values) for name, values in samples.items()},
        "batch_alerts_per_second_at_median": round(BATCH_SIZE * 1000 / median(samples["batch"])),
        "duplicate_races_passed": runs,
    }


def run_dataset(size, runs, warmups):
    with TemporaryDirectory() as directory:
        engine = create_engine(f"sqlite:///{Path(directory) / 'benchmark.db'}")

        def isolated_session():
            with Session(engine) as session:
                yield session

        try:
            with patch("app.main.engine", engine), patch.dict(
                app.dependency_overrides, {get_db: isolated_session},
            ), TestClient(app) as client:
                return measure(engine, client, size, runs, warmups)
        finally:
            engine.dispose()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sizes", nargs="+", type=int, default=[100, 1000, 5000])
    parser.add_argument("--runs", type=int, default=20)
    parser.add_argument("--warmups", type=int, default=3)
    args = parser.parse_args()
    if min(args.sizes) < 1 or args.runs < 2 or args.warmups < 0:
        parser.error("Use positive dataset sizes, at least two runs, and nonnegative warmups")
    print(json.dumps({
        "runs_per_dataset": args.runs,
        "warmups_per_dataset": args.warmups,
        "batch_size": BATCH_SIZE,
        "duplicate_workers": WORKERS,
        "datasets": [run_dataset(size, args.runs, args.warmups) for size in args.sizes],
    }, indent=2))


if __name__ == "__main__":
    main()
