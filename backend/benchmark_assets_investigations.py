"""Reproducible benchmark comparing legacy bulk reads vs aggregated/paginated endpoints."""

import argparse
import statistics
import time
from tempfile import TemporaryDirectory
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session

from app.database import enable_foreign_keys, get_db
from app.main import app
from app.migrations import migrate
from app.models import Alert, Investigation


def seed_database(engine, alert_count: int, asset_count: int = 25) -> None:
    severities = ("low", "medium", "high", "critical")
    integrations = ("windows", "linux", "sysmon", "custom-sensor")
    with Session(engine) as db:
        alerts = []
        for idx in range(1, alert_count + 1):
            alerts.append(Alert(
                event_id=f"bench-{idx}",
                timestamp=f"2026-12-24T{(idx // 60) % 24:02d}:{idx % 60:02d}:00.000000Z",
                normalized_timestamp=f"2026-12-24T{(idx // 60) % 24:02d}:{idx % 60:02d}:00.000000Z",
                original_timestamp=f"2026-12-24T{(idx // 60) % 24:02d}:{idx % 60:02d}:00Z",
                original_severity="10",
                origin="synthetic",
                source_key="bench",
                agent_name=f"host-{idx % asset_count:02d}",
                hostname=f"host-{idx % asset_count:02d}.example.test",
                title=f"Synthetic finding {idx}",
                severity=severities[idx % 4],
                integration=integrations[idx % 4],
                message="Synthetic benchmark message " * 4,
                status="new",
                raw_data={"synthetic": True, "padding": "x" * 200},
            ))
        db.add_all(alerts)
        db.flush()
        investigations = [
            Investigation(
                alert_id=alert.id,
                provider="ollama",
                model="bench-model",
                duration_seconds=1.25,
                analysis={
                    "schema_version": "2",
                    "risk_level": alert.severity,
                    "assessment": "inconclusive",
                    "observed_facts": ["e01"],
                    "inferred_conclusions": [],
                    "hypotheses": [],
                    "investigation_steps": ["Review surrounding synthetic events."],
                    "recommended_actions": [],
                    "uncertainties": ["Synthetic benchmark fixture."],
                    "insufficient_evidence": True,
                },
                evidence_snapshot=[
                    {"evidence_id": "e01", "field": "message", "value": "y" * 200, "truncated": False}
                ],
            )
            for idx, alert in enumerate(alerts)
            if idx % 4 == 0
        ]
        db.add_all(investigations)
        db.commit()


def measure(client: TestClient, path: str, warmups: int, runs: int) -> tuple[float, int]:
    for _ in range(warmups):
        response = client.get(path)
        response.raise_for_status()
    samples = []
    size_bytes = 0
    for _ in range(runs):
        start = time.perf_counter()
        response = client.get(path)
        response.raise_for_status()
        samples.append((time.perf_counter() - start) * 1000.0)
        size_bytes = len(response.content)
    return statistics.median(samples), size_bytes


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--sizes", nargs="+", type=int, default=[100, 1000, 5000])
    parser.add_argument("--warmups", type=int, default=2)
    parser.add_argument("--runs", type=int, default=10)
    args = parser.parse_args()

    for size in args.sizes:
        with TemporaryDirectory() as tmp:
            engine = create_engine(f"sqlite:///{Path(tmp) / 'bench.db'}")
            event.listen(engine, "connect", enable_foreign_keys)
            migrate(engine)
            seed_database(engine, size)

            def isolated_session():
                with Session(engine) as session:
                    yield session

            app.dependency_overrides[get_db] = isolated_session
            try:
                with TestClient(app) as client:
                    old_alerts_ms, old_alerts_b = measure(client, "/api/alerts", args.warmups, args.runs)
                    new_assets_ms, new_assets_b = measure(client, "/api/assets", args.warmups, args.runs)
                    old_inv_ms, old_inv_b = measure(client, "/api/investigations", args.warmups, args.runs)
                    new_inv_ms, new_inv_b = measure(client, "/api/investigations-page?limit=50", args.warmups, args.runs)
            finally:
                app.dependency_overrides.pop(get_db, None)
                engine.dispose()

            print(
                f"size={size} | "
                f"assets: /api/alerts {old_alerts_ms:.2f}ms/{old_alerts_b}B -> /api/assets {new_assets_ms:.2f}ms/{new_assets_b}B | "
                f"investigations: /api/investigations {old_inv_ms:.2f}ms/{old_inv_b}B -> /api/investigations-page {new_inv_ms:.2f}ms/{new_inv_b}B"
            )


if __name__ == "__main__":
    main()
