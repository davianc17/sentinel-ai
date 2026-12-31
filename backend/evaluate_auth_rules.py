"""Labeled synthetic evaluation harness and benchmark for CORR-001 / CORR-002."""

from __future__ import annotations

import argparse
import statistics
import time
from collections import Counter
from dataclasses import dataclass

from app.services.auth_rules import evaluate_linux_ssh_rules
from app.services.auth_timeline import build_auth_timelines
from test_auth_rules import make_coverage, ssh_record


@dataclass(frozen=True)
class EvalScenario:
    name: str
    records: list
    coverage_overrides: dict
    expected_status: str  # "evaluated" | "abstained"
    expected_rules: tuple[str, ...]


def build_scenarios() -> list[EvalScenario]:
    return [
        EvalScenario(
            "pos_corr_001_exact_5",
            [ssh_record(i, f"2026-12-31T10:0{i}:00Z") for i in range(1, 6)],
            {}, "evaluated", ("CORR-001",),
        ),
        EvalScenario(
            "pos_corr_001_with_pam_and_lifecycle",
            [ssh_record(i, f"2026-12-31T10:0{i}:00Z", eid=f"f-{i}") for i in range(1, 6)]
            + [ssh_record(10 + i, f"2026-12-31T10:0{i}:00Z", action="pam_authenticate", pam=True, eid=f"p-{i}") for i in range(1, 6)]
            + [ssh_record(99, "2026-12-31T10:05:30Z", action="connection-reset", outcome="failure")],
            {}, "evaluated", ("CORR-001",),
        ),
        EvalScenario(
            "pos_corr_002_fail_then_success",
            [ssh_record(i, f"2026-12-31T10:0{i}:00Z") for i in range(1, 6)]
            + [ssh_record(20, "2026-12-31T10:07:00Z", action="accepted-password", outcome="success")],
            {}, "evaluated", ("CORR-001", "CORR-002"),
        ),
        EvalScenario(
            "neg_four_failures_plus_pam",
            [ssh_record(i, f"2026-12-31T10:0{i}:00Z", eid=f"f-{i}") for i in range(1, 5)]
            + [ssh_record(10 + i, f"2026-12-31T10:0{i}:00Z", action="pam_authenticate", pam=True, eid=f"p-{i}") for i in range(1, 5)],
            {}, "evaluated", (),
        ),
        EvalScenario(
            "neg_success_before_failures_only",
            [ssh_record(1, "2026-12-31T10:00:30Z", action="accepted-password", outcome="success")]
            + [ssh_record(10 + i, f"2026-12-31T10:0{i}:00Z") for i in range(1, 6)],
            {}, "evaluated", ("CORR-001",),
        ),
        EvalScenario(
            "pos_success_between_qualifying_failures_and_later_failure",
            [ssh_record(i, f"2026-12-31T10:01:0{i}Z") for i in range(1, 6)]
            + [ssh_record(20, "2026-12-31T10:02:00Z", action="accepted-password", outcome="success"),
               ssh_record(21, "2026-12-31T10:03:00Z")],
            {}, "evaluated", ("CORR-001", "CORR-002"),
        ),
        EvalScenario(
            "neg_boundary_300s_plus_1ns",
            [
                ssh_record(1, "2026-12-31T10:01:00.000000000Z"),
                ssh_record(2, "2026-12-31T10:02:00.000000000Z"),
                ssh_record(3, "2026-12-31T10:03:00.000000000Z"),
                ssh_record(4, "2026-12-31T10:04:00.000000000Z"),
                ssh_record(5, "2026-12-31T10:06:00.000000001Z"),
            ],
            {}, "evaluated", (),
        ),
        EvalScenario(
            "neg_replay_duplicates",
            [ssh_record(i, "2026-12-31T10:01:00Z", eid="same") for i in range(1, 7)],
            {}, "evaluated", (),
        ),
        EvalScenario(
            "neg_split_accounts",
            [ssh_record(i, f"2026-12-31T10:01:0{i}Z", user="alice") for i in range(1, 4)]
            + [ssh_record(10 + i, f"2026-12-31T10:01:0{i}Z", user="bob") for i in range(1, 4)],
            {}, "evaluated", (),
        ),
        EvalScenario(
            "abstain_unvalidated_lateness",
            [ssh_record(i, f"2026-12-31T10:0{i}:00Z") for i in range(1, 6)],
            {"lateness_horizon_validated": False}, "abstained", (),
        ),
        EvalScenario(
            "abstain_truncated_scan",
            [ssh_record(i, f"2026-12-31T10:0{i}:00Z") for i in range(1, 6)],
            {"scan_truncated": True}, "abstained", (),
        ),
        EvalScenario(
            "abstain_operational_origin",
            [ssh_record(i, f"2026-12-31T10:0{i}:00Z", origin="operational") for i in range(1, 6)],
            {"origin": "operational"}, "abstained", (),
        ),
        EvalScenario(
            "abstain_conflicting_evidence",
            [ssh_record(i, f"2026-12-31T10:0{i}:00Z") for i in range(1, 6)]
            + [
                ssh_record(50, "2026-12-31T10:02:00Z", eid="conf", user="alice"),
                ssh_record(51, "2026-12-31T10:02:00Z", eid="conf", user="bob"),
            ],
            {}, "abstained", (),
        ),
    ]


def run_evaluation() -> dict:
    scenarios = build_scenarios()
    tp = fp = fn = abstained_expected = abstained_actual = 0
    mismatches = []
    for sc in scenarios:
        res = evaluate_linux_ssh_rules(
            build_auth_timelines(sc.records), make_coverage(**sc.coverage_overrides)
        )
        if sc.expected_status == "abstained":
            abstained_expected += 1
        if res.rule_status == "abstained":
            abstained_actual += 1
        expected = Counter(sc.expected_rules)
        actual = Counter(m.rule_id for m in res.matches)
        if res.rule_status != sc.expected_status or actual != expected:
            mismatches.append(sc.name)
        tp += sum((expected & actual).values())
        fp += sum((actual - expected).values())
        fn += sum((expected - actual).values())
    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    return {
        "scenarios": len(scenarios),
        "tp": tp, "fp": fp, "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "expected_abstentions": abstained_expected,
        "actual_abstentions": abstained_actual,
        "abstention_rate": round(abstained_actual / len(scenarios), 4),
        "mismatches": mismatches,
    }


def run_benchmark(sizes: list[int], warmups: int, runs: int) -> None:
    cov = make_coverage()
    for size in sizes:
        records = [
            ssh_record(
                i,
                f"2026-12-31T10:{(i // 60) % 15:02d}:{i % 60:02d}.{i % 999:03d}000000Z",
                user=f"user-{i % 10}",
                action="accepted-password" if i % 11 == 0 else "failed-password",
                outcome="success" if i % 11 == 0 else "failure",
            )
            for i in range(1, size + 1)
        ]
        tl = build_auth_timelines(records)
        for _ in range(warmups):
            evaluate_linux_ssh_rules(tl, cov)
        samples = []
        match_count = 0
        for _ in range(runs):
            t0 = time.perf_counter()
            res = evaluate_linux_ssh_rules(tl, cov)
            samples.append((time.perf_counter() - t0) * 1000.0)
            if res.rule_status != "evaluated":
                raise RuntimeError("Benchmark fixtures were not evaluated")
            match_count = len(res.matches)
        p95 = statistics.quantiles(samples, n=20, method="inclusive")[18] if runs > 1 else samples[0]
        print(
            f"size={size} | matches={match_count} | "
            f"median={statistics.median(samples):.3f}ms | p95={p95:.3f}ms | max={max(samples):.3f}ms"
        )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--sizes", nargs="+", type=int, default=[100, 1000, 5000])
    parser.add_argument("--warmups", type=int, default=2)
    parser.add_argument("--runs", type=int, default=10)
    args = parser.parse_args()
    if min(args.sizes) < 1 or args.warmups < 0 or args.runs < 1:
        parser.error("Use positive sizes and runs and nonnegative warmups")
    evaluation = run_evaluation()
    print("EVAL:", evaluation)
    if evaluation["mismatches"]:
        raise SystemExit(1)
    run_benchmark(args.sizes, args.warmups, args.runs)


if __name__ == "__main__":
    main()
