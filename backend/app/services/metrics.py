"""实验指标：基线/对照埋点与汇总（PhaseRun 墙钟 + token + 审核字段）。"""

from __future__ import annotations

import json
from typing import Any

from sqlalchemy.orm import Session

from ..models import PhaseRun, Vulnerability
from . import paths


def _utc_iso() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).isoformat()


def append_metric_event(event: dict[str, Any]) -> None:
    """追加一条 JSONL 指标事件（失败不影响流水线）。"""
    try:
        path = paths.metrics_events_path()
        payload = {"at": _utc_iso(), **event}
        with path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(payload, ensure_ascii=False) + "\n")
    except OSError:
        pass


def phase_attempt_counts(db: Session, vuln_id: int) -> dict[str, int]:
    rows = (
        db.query(PhaseRun.phase, PhaseRun.status)
        .filter(PhaseRun.vulnerability_id == vuln_id)
        .all()
    )
    counts = {"docker": 0, "poc": 0, "review": 0, "tools_builder": 0}
    for phase, _status in rows:
        key = str(phase or "")
        if key in counts:
            counts[key] += 1
    return counts


def phase_durations_seconds(db: Session, vuln_id: int) -> dict[str, float]:
    rows = (
        db.query(PhaseRun)
        .filter(PhaseRun.vulnerability_id == vuln_id)
        .all()
    )
    totals: dict[str, float] = {
        "docker": 0.0,
        "poc": 0.0,
        "review": 0.0,
        "tools_builder": 0.0,
    }
    for run in rows:
        key = str(run.phase or "")
        if key not in totals:
            continue
        if run.started_at and run.finished_at:
            delta = (run.finished_at - run.started_at).total_seconds()
            if delta > 0:
                totals[key] += float(delta)
    return totals


def phase_tokens(db: Session, vuln_id: int) -> dict[str, int]:
    """按阶段汇总该漏洞所有 PhaseRun 的 token（多次 attempt 求和）。

    tokens_observer 仅汇总独立 Observer LLM；打断后的 Codex resume 已计入
    docker/poc 的 Worker token，二者不重叠。
    """
    detail = phase_tokens_detail(db, vuln_id)
    phases = detail.get("phases") or {}
    return {
        "docker": int((phases.get("docker") or {}).get("total") or 0),
        "poc": int((phases.get("poc") or {}).get("total") or 0),
        "review": int((phases.get("review") or {}).get("total") or 0),
        "tools_builder": int((phases.get("tools_builder") or {}).get("total") or 0),
        "observer": int((phases.get("observer") or {}).get("total") or 0),
    }


def _empty_token_io() -> dict[str, int]:
    return {"input": 0, "output": 0, "cached": 0, "total": 0}


def _add_token_io(
    dst: dict[str, int], *, tin: int, tout: int, tcached: int
) -> None:
    dst["input"] += int(tin or 0)
    dst["output"] += int(tout or 0)
    dst["cached"] += int(tcached or 0)
    dst["total"] = int(dst["input"]) + int(dst["output"])


def _merge_token_io(dst: dict[str, int], src: dict[str, Any] | None) -> None:
    if not isinstance(src, dict):
        return
    _add_token_io(
        dst,
        tin=int(src.get("input") or 0),
        tout=int(src.get("output") or 0),
        tcached=int(src.get("cached") or 0),
    )


def phase_tokens_detail(db: Session, vuln_id: int) -> dict[str, Any]:
    """按阶段与 LLM 角色汇总 input / output / cached（多次 attempt 求和）。

    - phases: docker / poc / review / tools_builder / observer
    - roles: worker(=docker+poc) / reviewer / tools_builder / observer
    - total: 全角色合计（observer 与其它角色不重叠）
    """
    phases = {
        "docker": _empty_token_io(),
        "poc": _empty_token_io(),
        "review": _empty_token_io(),
        "tools_builder": _empty_token_io(),
        "observer": _empty_token_io(),
    }
    rows = (
        db.query(PhaseRun)
        .filter(PhaseRun.vulnerability_id == vuln_id)
        .all()
    )
    for run in rows:
        key = str(run.phase or "")
        if key in ("docker", "poc", "review", "tools_builder"):
            tin = int(run.tokens_input or 0)
            tout = int(run.tokens_output or 0)
            tcached = int(run.tokens_cached or 0)
            # 历史行可能只有 total
            if not tin and not tout:
                total = run.tokens_total
                if total is not None:
                    tin = int(total or 0)
            _add_token_io(phases[key], tin=tin, tout=tout, tcached=tcached)

        oin = int(run.tokens_observer_input or 0)
        oout = int(run.tokens_observer_output or 0)
        ocached = int(run.tokens_observer_cached or 0)
        if not oin and not oout:
            obs = run.tokens_observer_total
            if obs is not None:
                oin = int(obs or 0)
        if oin or oout or ocached:
            _add_token_io(phases["observer"], tin=oin, tout=oout, tcached=ocached)

    roles = {
        "worker": _empty_token_io(),
        "reviewer": dict(phases["review"]),
        "tools_builder": dict(phases["tools_builder"]),
        "observer": dict(phases["observer"]),
    }
    _merge_token_io(roles["worker"], phases["docker"])
    _merge_token_io(roles["worker"], phases["poc"])

    total = _empty_token_io()
    for role_io in roles.values():
        _merge_token_io(total, role_io)

    return {"phases": phases, "roles": roles, "total": total}


def record_vuln_outcome(
    db: Session,
    vuln: Vulnerability,
    *,
    event: str,
    cohort: str | None = None,
    extra: dict[str, Any] | None = None,
) -> None:
    attempts = phase_attempt_counts(db, vuln.id)
    durations = phase_durations_seconds(db, vuln.id)
    tokens = phase_tokens(db, vuln.id)
    payload: dict[str, Any] = {
        "event": event,
        "vuln_id": vuln.id,
        "identifier": vuln.identifier,
        "component": vuln.component,
        "status": vuln.status,
        "cohort": cohort,
        "docker_attempts": attempts["docker"],
        "poc_attempts": attempts["poc"],
        "review_rounds": int(getattr(vuln, "review_rounds", 0) or 0),
        "review_phase_runs": attempts["review"],
        "review_forced_pass": bool(getattr(vuln, "review_forced_pass", False)),
        "duration_docker_s": round(durations["docker"], 2),
        "duration_poc_s": round(durations["poc"], 2),
        "duration_review_s": round(durations["review"], 2),
        "duration_tools_builder_s": round(durations["tools_builder"], 2),
        "tokens_docker": tokens["docker"],
        "tokens_poc": tokens["poc"],
        "tokens_review": tokens["review"],
        "tokens_tools_builder": tokens["tools_builder"],
        "tokens_observer": tokens["observer"],
        "tokens_total": (
            tokens["docker"]
            + tokens["poc"]
            + tokens["review"]
            + tokens["tools_builder"]
            + tokens["observer"]
        ),
    }
    if extra:
        payload.update(extra)
    append_metric_event(payload)


def summarize_events(*, limit: int = 5000) -> dict[str, Any]:
    """从 metrics events 汇总审核/吞吐/token 粗指标。"""
    path = paths.metrics_events_path()
    events: list[dict[str, Any]] = []
    if path.is_file():
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except OSError:
            lines = []
        for line in lines[-limit:]:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict):
                events.append(obj)

    completed = [e for e in events if e.get("event") == "completed"]
    review_pass = [e for e in events if e.get("event") == "review_pass"]
    review_reject = [e for e in events if e.get("event") == "review_reject"]
    review_forced = [e for e in events if e.get("event") == "review_forced_pass"]
    review_exhausted = [e for e in events if e.get("event") == "review_exhausted"]
    first_pass = [
        e for e in review_pass if int(e.get("review_rounds") or 0) == 0
    ]

    def _avg(vals: list[float]) -> float | None:
        if not vals:
            return None
        return round(sum(vals) / len(vals), 2)

    return {
        "events_total": len(events),
        "completed": len(completed),
        "completed_clean": len(
            [e for e in completed if not e.get("review_forced_pass")]
        ),
        "completed_forced": len(
            [e for e in completed if e.get("review_forced_pass")]
        ),
        "review_pass": len(review_pass),
        "review_reject": len(review_reject),
        "review_forced_pass": len(review_forced),
        "review_exhausted": len(review_exhausted),
        "review_first_pass_rate": (
            round(len(first_pass) / len(review_pass), 3) if review_pass else None
        ),
        "avg_docker_attempts": _avg(
            [float(e["docker_attempts"]) for e in completed if e.get("docker_attempts") is not None]
        ),
        "avg_poc_attempts": _avg(
            [float(e["poc_attempts"]) for e in completed if e.get("poc_attempts") is not None]
        ),
        "avg_duration_docker_s": _avg(
            [float(e["duration_docker_s"]) for e in completed if e.get("duration_docker_s") is not None]
        ),
        "avg_duration_poc_s": _avg(
            [float(e["duration_poc_s"]) for e in completed if e.get("duration_poc_s") is not None]
        ),
        "avg_tokens_docker": _avg(
            [float(e["tokens_docker"]) for e in completed if e.get("tokens_docker") is not None]
        ),
        "avg_tokens_poc": _avg(
            [float(e["tokens_poc"]) for e in completed if e.get("tokens_poc") is not None]
        ),
        "avg_tokens_review": _avg(
            [float(e["tokens_review"]) for e in completed if e.get("tokens_review") is not None]
        ),
        "avg_tokens_tools_builder": _avg(
            [
                float(e["tokens_tools_builder"])
                for e in completed
                if e.get("tokens_tools_builder") is not None
            ]
        ),
        "avg_tokens_observer": _avg(
            [
                float(e["tokens_observer"])
                for e in completed
                if e.get("tokens_observer") is not None
            ]
        ),
        "avg_tokens_total": _avg(
            [float(e["tokens_total"]) for e in completed if e.get("tokens_total") is not None]
        ),
        "by_cohort": _by_cohort(completed),
    }


def _by_cohort(completed: list[dict[str, Any]]) -> dict[str, Any]:
    groups: dict[str, list[dict[str, Any]]] = {}
    for e in completed:
        key = str(e.get("cohort") or "unknown")
        groups.setdefault(key, []).append(e)
    out: dict[str, Any] = {}
    for key, items in groups.items():
        forced = sum(1 for e in items if e.get("review_forced_pass"))

        def _avg(vals: list[float]) -> float | None:
            if not vals:
                return None
            return round(sum(vals) / len(vals), 2)

        out[key] = {
            "completed": len(items),
            "forced": forced,
            "clean": len(items) - forced,
            "avg_tokens_total": _avg(
                [
                    float(e["tokens_total"])
                    for e in items
                    if e.get("tokens_total") is not None
                ]
            ),
            "avg_tokens_observer": _avg(
                [
                    float(e["tokens_observer"])
                    for e in items
                    if e.get("tokens_observer") is not None
                ]
            ),
        }
    return out


def daily_token_averages(*, days: int = 30) -> dict[str, Any]:
    """按 finished_at 日期汇总各阶段日均 token（仅统计已落库 tokens 的 PhaseRun）。

    额外给出总体日均输入 / 输出 / 缓存，以及当日缓存命中率
    （sum(cached) / sum(input)，缓存 ⊆ 输入）。
    """
    from datetime import datetime, timedelta, timezone

    from ..models import SessionLocal

    days = max(1, min(int(days), 365))
    now = datetime.now(timezone.utc)
    start = (now - timedelta(days=days - 1)).replace(
        hour=0, minute=0, second=0, microsecond=0
    )

    buckets: dict[str, dict[str, Any]] = {}
    for i in range(days):
        key = (start + timedelta(days=i)).strftime("%Y-%m-%d")
        buckets[key] = {
            "docker": [],
            "poc": [],
            "review": [],
            "tools_builder": [],
            "observer": [],
            "docker_input": [],
            "docker_output": [],
            "docker_cached": [],
            "poc_input": [],
            "poc_output": [],
            "poc_cached": [],
            "review_input": [],
            "review_output": [],
            "review_cached": [],
            "tools_builder_input": [],
            "tools_builder_output": [],
            "tools_builder_cached": [],
            "observer_input": [],
            "observer_output": [],
            "observer_cached": [],
            "total": [],
            "input": [],
            "output": [],
            "cached": [],
            "sum_input": 0,
            "sum_cached": 0,
            "has_cached_metric": False,
        }

    with SessionLocal() as db:
        rows = (
            db.query(PhaseRun)
            .filter(
                PhaseRun.finished_at.isnot(None),
                PhaseRun.finished_at >= start,
                PhaseRun.phase.in_(("docker", "poc", "review", "tools_builder")),
            )
            .all()
        )
        for run in rows:
            finished = run.finished_at
            if finished is None:
                continue
            if finished.tzinfo is None:
                finished = finished.replace(tzinfo=timezone.utc)
            day = finished.astimezone(timezone.utc).strftime("%Y-%m-%d")
            if day not in buckets:
                continue
            phase = str(run.phase or "")
            tin = int(run.tokens_input or 0)
            tout = int(run.tokens_output or 0)
            total = run.tokens_total
            if total is None:
                total = tin + tout if (tin or tout) else None
            if total is not None and phase in (
                "docker",
                "poc",
                "review",
                "tools_builder",
            ):
                buckets[day][phase].append(float(total))
                buckets[day]["total"].append(float(total))
                buckets[day][f"{phase}_input"].append(float(tin))
                buckets[day][f"{phase}_output"].append(float(tout))
                cached_for_avg = int(run.tokens_cached or 0) if run.tokens_cached is not None else 0
                buckets[day][f"{phase}_cached"].append(float(cached_for_avg))
                if tin or tout or total:
                    buckets[day]["input"].append(float(tin))
                    buckets[day]["output"].append(float(tout))
                tcached = run.tokens_cached
                if tcached is not None:
                    buckets[day]["has_cached_metric"] = True
                    buckets[day]["cached"].append(float(tcached))
                    buckets[day]["sum_cached"] += int(tcached)
                    buckets[day]["sum_input"] += tin
                elif tin > 0:
                    # 无 cached 字段的历史记录不参与命中率，但仍计入日均输入
                    pass
            oin = int(run.tokens_observer_input or 0)
            oout = int(run.tokens_observer_output or 0)
            ocached = (
                int(run.tokens_observer_cached or 0)
                if run.tokens_observer_cached is not None
                else 0
            )
            obs = run.tokens_observer_total
            if obs is None and (oin or oout):
                obs = oin + oout
            if obs is not None:
                buckets[day]["observer"].append(float(obs))
                buckets[day]["observer_input"].append(float(oin))
                buckets[day]["observer_output"].append(float(oout))
                buckets[day]["observer_cached"].append(float(ocached))

    def _avg(vals: list[float]) -> float | None:
        if not vals:
            return None
        return round(sum(vals) / len(vals), 2)

    series = []
    for day in sorted(buckets.keys()):
        b = buckets[day]
        cache_hit_rate: float | None = None
        if b["has_cached_metric"] and b["sum_input"] > 0:
            cache_hit_rate = round(100.0 * float(b["sum_cached"]) / float(b["sum_input"]), 2)
        series.append(
            {
                "date": day,
                "avg_docker": _avg(b["docker"]),
                "avg_poc": _avg(b["poc"]),
                "avg_review": _avg(b["review"]),
                "avg_tools_builder": _avg(b["tools_builder"]),
                "avg_observer": _avg(b["observer"]),
                "avg_total": _avg(b["total"]),
                "avg_input": _avg(b["input"]),
                "avg_output": _avg(b["output"]),
                "avg_cached": _avg(b["cached"]),
                "avg_docker_input": _avg(b["docker_input"]),
                "avg_docker_output": _avg(b["docker_output"]),
                "avg_docker_cached": _avg(b["docker_cached"]),
                "avg_poc_input": _avg(b["poc_input"]),
                "avg_poc_output": _avg(b["poc_output"]),
                "avg_poc_cached": _avg(b["poc_cached"]),
                "avg_review_input": _avg(b["review_input"]),
                "avg_review_output": _avg(b["review_output"]),
                "avg_review_cached": _avg(b["review_cached"]),
                "avg_tools_builder_input": _avg(b["tools_builder_input"]),
                "avg_tools_builder_output": _avg(b["tools_builder_output"]),
                "avg_tools_builder_cached": _avg(b["tools_builder_cached"]),
                "avg_observer_input": _avg(b["observer_input"]),
                "avg_observer_output": _avg(b["observer_output"]),
                "avg_observer_cached": _avg(b["observer_cached"]),
                "cache_hit_rate": cache_hit_rate,
                "n_docker": len(b["docker"]),
                "n_poc": len(b["poc"]),
                "n_review": len(b["review"]),
                "n_tools_builder": len(b["tools_builder"]),
                "n_observer": len(b["observer"]),
                "n_total": len(b["total"]),
            }
        )
    return {"days": days, "series": series}


def heuristic_artifact_checks(
    *,
    report_text: str,
    poc_help: str | None,
    nuclei_yamls: list[str],
) -> dict[str, Any]:
    """无靶场时的产物启发式抽检（基线用，非金标准）。"""
    issues: list[str] = []
    if not (report_text or "").strip():
        issues.append("report_empty")
    else:
        # 粗判：报告过短
        if len(report_text.strip()) < 200:
            issues.append("report_too_short")
    help_text = poc_help or ""
    if not help_text.strip():
        issues.append("poc_help_missing")
    else:
        # 通用 CLI 迹象
        if "--url" not in help_text and "-u" not in help_text and "url" not in help_text.lower():
            issues.append("poc_help_no_url_flag")
        # 写死本机
        for needle in ("127.0.0.1", "localhost", "autopoc-"):
            if needle in help_text:
                issues.append(f"poc_help_hardcoded:{needle}")
                break
    if not nuclei_yamls:
        issues.append("nuclei_missing")
    else:
        joined = "\n".join(nuclei_yamls)
        if "matchers:" not in joined and "matcher-condition" not in joined:
            issues.append("nuclei_no_matchers")
        if "http://" in joined or "127.0.0.1" in joined:
            # 模板里硬编码目标较可疑（host 应由 -u 注入）
            if "127.0.0.1" in joined or "localhost" in joined:
                issues.append("nuclei_hardcoded_host")
    usable = "ok" if not issues else ("partial" if len(issues) <= 2 else "unusable")
    return {"verdict": usable, "issues": issues}
