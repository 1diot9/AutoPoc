#!/usr/bin/env python3
"""汇总 Reviewer / 吞吐 / token 实验指标（读取 data/metrics/events.jsonl + DB）。

用法:
  python scripts/metrics/eval_metrics.py
  python scripts/metrics/eval_metrics.py --json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BACKEND = ROOT / "backend"
sys.path.insert(0, str(BACKEND))

from app.models import PhaseRun, SessionLocal, Vulnerability, init_db  # noqa: E402
from app.services.metrics import summarize_events  # noqa: E402
from app.services.pipeline.review import is_review_exhausted_failure  # noqa: E402


def _avg(vals: list[float]) -> float | None:
    if not vals:
        return None
    return round(sum(vals) / len(vals), 2)


def db_snapshot() -> dict:
    with SessionLocal() as db:
        completed = (
            db.query(Vulnerability).filter(Vulnerability.status == "completed").all()
        )
        clean = [v for v in completed if not getattr(v, "review_forced_pass", False)]
        forced = [v for v in completed if getattr(v, "review_forced_pass", False)]
        failed = (
            db.query(Vulnerability).filter(Vulnerability.status == "failed").all()
        )
        exhausted = [
            v for v in failed if is_review_exhausted_failure(v.status, v.error)
        ]
        pending_review = (
            db.query(Vulnerability)
            .filter(Vulnerability.status == "pending_review")
            .count()
        )
        review_rejected = (
            db.query(Vulnerability)
            .filter(Vulnerability.status == "review_rejected")
            .count()
        )
        review_runs = (
            db.query(PhaseRun).filter(PhaseRun.phase == "review").count()
        )
        first_pass = sum(
            1
            for v in clean
            if int(getattr(v, "review_rounds", 0) or 0) == 0
            and not getattr(v, "review_forced_pass", False)
        )

        # PhaseRun 全局按阶段平均 token（有 tokens_total 的行）
        phase_avgs: dict[str, float | None] = {}
        for phase in ("docker", "poc", "review", "tools_builder"):
            rows = (
                db.query(PhaseRun.tokens_total)
                .filter(
                    PhaseRun.phase == phase,
                    PhaseRun.tokens_total.isnot(None),
                )
                .all()
            )
            vals = [float(t[0]) for t in rows if t[0] is not None]
            phase_avgs[phase] = _avg(vals)

        return {
            "completed_total": len(completed),
            "completed_clean": len(clean),
            "completed_forced": len(forced),
            "forced_pass_rate": (
                round(len(forced) / len(completed), 3) if completed else None
            ),
            "failed_review_exhausted": len(exhausted),
            "pending_review": pending_review,
            "review_rejected": review_rejected,
            "review_phase_runs": review_runs,
            "approx_first_pass_among_clean": (
                round(first_pass / len(clean), 3) if clean else None
            ),
            "avg_tokens_per_phase_run": phase_avgs,
        }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    init_db()
    events = summarize_events()
    snap = db_snapshot()
    report = {"events": events, "db": snap}
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print("=== metrics events ===")
        print(json.dumps(events, ensure_ascii=False, indent=2))
        print("=== db snapshot ===")
        print(json.dumps(snap, ensure_ascii=False, indent=2))
        print(
            "\n判定参考：Reviewer 值得保留 ≈ 盲测/抽检不可用占比下降，"
            "且 failed_review_exhausted / completed 不宜过高；"
            "Memory 值得保留 ≈ 同组件后续 docker_attempts/时长下降 ≥30%；"
            "Token 效率看 avg_tokens_docker / avg_tokens_poc / avg_tokens_review / "
            "avg_tokens_tools_builder / "
            "avg_tokens_observer（仅 Observer 独立 LLM；resume 计入 Worker）。"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
