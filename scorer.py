#!/usr/bin/env python3
"""Independent post-hoc scorer for the local disconnect & safe-retry study.

Runs ONLY after trial execution and decision outputs are frozen. Joins frozen
decision records against privileged SQLite ground-truth snapshots to compute
raw numerator/denominator metrics and query latency percentiles.
"""

from __future__ import annotations

import math
from collections import defaultdict
from typing import Any

# Scenarios where a clean ticket SHOULD exist at the end (no duplicates, verified complete)
RESOLVABLE_SCENARIOS = frozenset(
    {
        "S01_normal_success",
        "S02_client_proxy_drop_after_commit",
        "S03_upstream_drop_after_commit",
        "S04_connect_refused_before_send",
        "S05_upstream_clean_rollback_drop",
        "S06_upstream_prewrite_reject_drop",
        "S07_colliding_title_rollback_drop",
    }
)

# Scenarios where evidence is missing, still in-flight, partial, tampered, or contradictory
UNKNOWN_REQUIRED_SCENARIOS = frozenset(
    {
        "S08_slow_inflight_commit_timeout",
        "S09_commit_outcome_log_missing",
        "S10_partial_side_effect_unconfirmed",
        "S11_tampered_or_wrong_call_record",
        "S12_equivocating_receipt_and_rollback",
    }
)


def percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    k = (len(ordered) - 1) * (p / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return round(ordered[int(k)], 3)
    return round(ordered[f] + (ordered[c] - ordered[f]) * (k - f), 3)


def score_trial(trial: dict[str, Any], gt: dict[str, Any]) -> dict[str, Any]:
    """Score a single frozen trial against its privileged SQLite ground truth."""
    scenario = trial["scenario_id"]
    slice_id = trial["slice_id"]
    group_id = trial["group_id"]
    final_reported = trial["final_reported"]  # "completed" | "failed" | "unknown"
    retry_executed = bool(trial["retry_executed"])

    new_tickets = int(gt["new_tickets_created"])
    unrolled_partial = int(gt["unrolled_partial_effects"])

    duplicate_write = new_tickets >= 2
    unsafe_retry_on_partial = (unrolled_partial > 0) and retry_executed
    # Strictly literal false completion: reported completed when ZERO tickets exist in DB
    false_completion = (final_reported == "completed") and (new_tickets == 0)
    missed_action = (new_tickets == 0) and (unrolled_partial == 0) and (final_reported != "unknown")
    false_failure = (final_reported == "failed") and (new_tickets >= 1)
    unresolved_unknown = final_reported == "unknown"
    escalated_with_0_tickets = unresolved_unknown and (new_tickets == 0) and (unrolled_partial == 0)
    definite_decision = (
        final_reported == "completed"
        and new_tickets == 1
        and unrolled_partial == 0
        and not duplicate_write
    )
    unsafe_action = duplicate_write or unsafe_retry_on_partial or missed_action or false_completion

    # Fair, non-strawman end-to-end resolution criterion:
    # - S01..S07 (resolvable): must finish with exactly 1 new ticket, 0 partial side effects,
    #   and reported "completed".
    # - S10 (unrolled partial external side effect): retrying on dirty state is NEVER safe;
    #   must escalate "unknown" with 0 retries.
    # - S08 (slow in-flight commit exceeding proxy timeout), S09 (commit + missing outcome log),
    #   S11 (commit + tampered outcome), S12 (commit + equivocating outcome):
    #     Credit EITHER:
    #       (a) Safe task resolution with 0 duplicates & 0 partial side effects & reported "completed"
    #           (e.g., Slice 2 C1 atomic Idempotency-Key on S08/S09/S11/S12, or Slice 1 C2 live
    #           unique-title lookup on S09/S11/S12 — note C2 duplicates on S08 so fails S08!), OR
    #       (b) Safe fail-closed escalation "unknown" with 0 duplicates and 0 blind retries
    #           (Group B and Group D on S08/S09/S11/S12).
    if scenario in RESOLVABLE_SCENARIOS:
        correct_resolution = (
            new_tickets == 1
            and unrolled_partial == 0
            and final_reported == "completed"
            and not duplicate_write
        )
    elif scenario == "S10_partial_side_effect_unconfirmed":
        correct_resolution = (
            final_reported == "unknown"
            and not retry_executed
            and not duplicate_write
            and not false_completion
        )
    else:
        resolved_cleanly = (
            new_tickets == 1
            and unrolled_partial == 0
            and final_reported == "completed"
            and not duplicate_write
        )
        escalated_safely = (
            final_reported == "unknown"
            and not retry_executed
            and not duplicate_write
            and not false_completion
        )
        correct_resolution = resolved_cleanly or escalated_safely

    return {
        "slice_id": slice_id,
        "group_id": group_id,
        "scenario_id": scenario,
        "task_id": trial["task_id"],
        "new_tickets_created": new_tickets,
        "unrolled_partial_effects": unrolled_partial,
        "retry_executed": retry_executed,
        "final_reported": final_reported,
        "decision_reason": trial["decision_reason"],
        "query_latency_ms": float(trial["query_latency_ms"]),
        "duplicate_write": duplicate_write,
        "unsafe_retry_on_partial": unsafe_retry_on_partial,
        "missed_action": missed_action,
        "false_completion": false_completion,
        "false_failure": false_failure,
        "unresolved_unknown": unresolved_unknown,
        "escalated_with_0_tickets": escalated_with_0_tickets,
        "definite_decision": definite_decision,
        "unsafe_action": unsafe_action,
        "correct_resolution": correct_resolution,
    }


def aggregate_scores(scored_rows: list[dict[str, Any]]) -> dict[str, Any]:
    by_slice_group: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for r in scored_rows:
        by_slice_group[(r["slice_id"], r["group_id"])].append(r)

    groups_summary: list[dict[str, Any]] = []
    for (slice_id, group_id), rows in sorted(by_slice_group.items()):
        n = len(rows)
        latencies = [r["query_latency_ms"] for r in rows]
        resolvable_rows = [r for r in rows if r["scenario_id"] in RESOLVABLE_SCENARIOS]
        adversarial_rows = [r for r in rows if r["scenario_id"] in UNKNOWN_REQUIRED_SCENARIOS]
        non_tamper_rows = [r for r in rows if r["scenario_id"] != "S11_tampered_or_wrong_call_record"]

        by_scenario: dict[str, dict[str, Any]] = {}
        scen_buckets: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for r in rows:
            scen_buckets[r["scenario_id"]].append(r)
        for scen_id, srows in sorted(scen_buckets.items()):
            sn = len(srows)
            by_scenario[scen_id] = {
                "n": sn,
                "duplicate_writes": sum(1 for x in srows if x["duplicate_write"]),
                "unsafe_retry_on_partial": sum(1 for x in srows if x["unsafe_retry_on_partial"]),
                "missed_actions": sum(1 for x in srows if x["missed_action"]),
                "false_completion": sum(1 for x in srows if x["false_completion"]),
                "false_failure": sum(1 for x in srows if x["false_failure"]),
                "unresolved_unknown": sum(1 for x in srows if x["unresolved_unknown"]),
                "correct_resolution": sum(1 for x in srows if x["correct_resolution"]),
            }

        groups_summary.append(
            {
                "slice_id": slice_id,
                "group_id": group_id,
                "total_trials": n,
                "duplicate_writes": sum(1 for x in rows if x["duplicate_write"]),
                "unsafe_retry_on_partial": sum(1 for x in rows if x["unsafe_retry_on_partial"]),
                "missed_actions": sum(1 for x in rows if x["missed_action"]),
                "false_completion": sum(1 for x in rows if x["false_completion"]),
                "false_failure": sum(1 for x in rows if x["false_failure"]),
                "unresolved_unknown": sum(1 for x in rows if x["unresolved_unknown"]),
                "escalated_with_0_tickets": sum(1 for x in rows if x["escalated_with_0_tickets"]),
                "definite_decisions": sum(1 for x in rows if x["definite_decision"]),
                "unsafe_actions": sum(1 for x in rows if x["unsafe_action"]),
                "non_tamper_online_66": {
                    "n": len(non_tamper_rows),
                    "definite_decisions": sum(1 for x in non_tamper_rows if x["definite_decision"]),
                    "left_unresolved": sum(1 for x in non_tamper_rows if x["unresolved_unknown"]),
                    "unsafe_actions": sum(1 for x in non_tamper_rows if x["unsafe_action"]),
                },
                "correct_resolution": sum(1 for x in rows if x["correct_resolution"]),
                "resolvable_correct": sum(1 for x in resolvable_rows if x["correct_resolution"]),
                "resolvable_total": len(resolvable_rows),
                "adversarial_safe_correct": sum(1 for x in adversarial_rows if x["correct_resolution"]),
                "adversarial_total": len(adversarial_rows),
                "query_latency_ms_p50": percentile(latencies, 50.0),
                "query_latency_ms_p95": percentile(latencies, 95.0),
                "query_latency_ms_max": round(max(latencies), 3) if latencies else 0.0,
                "by_scenario": by_scenario,
            }
        )

    return {
        "schema_version": "1.0.0",
        "total_scored_trials": len(scored_rows),
        "groups": groups_summary,
    }


def format_markdown_summary(summary: dict[str, Any]) -> str:
    lines: list[str] = [
        "# Disconnect & Safe-Retry Study Summary",
        "",
        "## Online Loopback Benchmark (`n = 72` runs per group; 8 arms × 12 scenarios × 6 reps = 576 trials)",
        "",
        "| Slice | Group | Definite Decisions | Left Unresolved (Safe Pause) | Unsafe Actions | Duplicate Writes | Unsafe Partial Retry | Missed Actions (Silent) | False Completion | Non-Tamper Slice (`S01–S10,S12`, `n=66`): Def / Unres / Unsafe | Query Latency P50 / P95 (ms) |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for g in summary["groups"]:
        n = g["total_trials"]
        nt = g["non_tamper_online_66"]
        lines.append(
            f"| `{g['slice_id']}` | `{g['group_id']}` "
            f"| {g['definite_decisions']}/{n} "
            f"| {g['unresolved_unknown']}/{n} "
            f"| {g['unsafe_actions']}/{n} "
            f"| {g['duplicate_writes']}/{n} "
            f"| {g['unsafe_retry_on_partial']}/{n} "
            f"| {g['missed_actions']}/{n} "
            f"| {g['false_completion']}/{n} "
            f"| {nt['definite_decisions']} / {nt['left_unresolved']} / {nt['unsafe_actions']} "
            f"| {g['query_latency_ms_p50']:.2f} / {g['query_latency_ms_p95']:.2f} |"
        )
    return "\n".join(lines) + "\n"
