#!/usr/bin/env python3
"""回填 PhaseRun.tokens_observer_*：去掉旧口径里混入的 Codex resume，并尽量拆分 in/out。

背景：
- 旧逻辑把 Observer 打断后的 Codex resume 计入 tokens_observer_*（与 Worker 重叠）。
- 旧 live 日志只写了合计 `tokens=N`，没有 in/out。
- 新逻辑：Observer 只计独立 LLM；日志为 `tokens in=… out=… total=…`，并另发
  kind=tokens source=observer。

回填策略（仅 phase=poc 且 tokens_observer_total>0）：
1. 若已是「小额且已有 out」→ 视为正确，跳过。
2. 否则从 live.events 在 run 时间窗内找 interrupt 前 tokens 与 conclude 前边界，
   用 old_obs - resume 还原 LLM in/out；若与日志合计吻合则采用。
3. 还原失败但日志有合计 → 用已正确样本的中位 in 占比拆分合计。
4. 新格式日志（in=/out=）直接按时间窗求和。

用法:
  python scripts/metrics/backfill_observer_tokens.py           # dry-run
  python scripts/metrics/backfill_observer_tokens.py --apply   # 写入 DB
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from statistics import median

ROOT = Path(__file__).resolve().parents[2]
BACKEND = ROOT / "backend"
sys.path.insert(0, str(BACKEND))

from app.models import PhaseRun, SessionLocal, Vulnerability, init_db  # noqa: E402
from app.services.paths import vuln_live_events_path  # noqa: E402

_CST = timezone(timedelta(hours=8))
_UTC = timezone.utc
_SLACK = timedelta(seconds=120)
_NEW_USAGE_RE = re.compile(
    r"tokens\s+in=(?P<tin>\d+)\s+out=(?P<tout>\d+)"
    r"(?:\s+cached=(?P<cached>\d+))?\s+total=(?P<total>\d+)",
    re.I,
)
_OLD_TOTAL_RE = re.compile(r"tokens=(\d+)")
# 旧口径混入 resume 后通常远大于纯 LLM（数万～千万）；纯 LLM 一般 < 2e4
_INFLATED_MIN = 20_000


@dataclass
class ObsUsage:
    input: int = 0
    output: int = 0
    cached: int = 0

    @property
    def total(self) -> int:
        return self.input + self.output

    def add(self, other: "ObsUsage") -> "ObsUsage":
        return ObsUsage(
            self.input + other.input,
            self.output + other.output,
            self.cached + other.cached,
        )


@dataclass
class LiveEv:
    idx: int
    ts_hms: str
    kind: str
    text: str
    source: str
    phase_label: str
    input: int
    output: int
    cached: int
    raw: dict


def _as_naive_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt
    return dt.astimezone(_UTC).replace(tzinfo=None)


def _event_utc_on_date(ts_hms: str, day: datetime) -> datetime | None:
    try:
        h, m, s = (int(x) for x in ts_hms.split(":"))
    except ValueError:
        return None
    cst = datetime(day.year, day.month, day.day, h, m, s, tzinfo=_CST)
    return cst.astimezone(_UTC).replace(tzinfo=None)


def _in_window(ts_hms: str, started: datetime, finished: datetime) -> bool:
    days = {started.date(), finished.date()}
    days.add((started - timedelta(days=1)).date())
    days.add((finished + timedelta(days=1)).date())
    lo = started - _SLACK
    hi = finished + _SLACK
    for d in days:
        utc = _event_utc_on_date(ts_hms, datetime(d.year, d.month, d.day))
        if utc is not None and lo <= utc <= hi:
            return True
    return False


def _load_events(path: Path) -> list[LiveEv]:
    if not path.is_file():
        return []
    out: list[LiveEv] = []
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    for i, line in enumerate(lines):
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue
        ts = str(obj.get("ts") or "").strip()
        kind = str(obj.get("kind") or "")
        tin = tout = tcached = 0
        if kind == "tokens":
            try:
                tin = int(obj.get("input") or 0)
                tout = int(obj.get("output") or 0)
                tcached = int(obj.get("cached") or 0)
            except (TypeError, ValueError):
                tin = tout = tcached = 0
        out.append(
            LiveEv(
                idx=i,
                ts_hms=ts,
                kind=kind,
                text=str(obj.get("text") or ""),
                source=str(obj.get("source") or ""),
                phase_label=str(obj.get("phase_label") or ""),
                input=tin,
                output=tout,
                cached=tcached,
                raw=obj,
            )
        )
    return out


def _parse_confirm_usage(text: str) -> ObsUsage | None:
    if "Observer 确认" not in text:
        return None
    m = _NEW_USAGE_RE.search(text)
    if m:
        return ObsUsage(
            int(m.group("tin")),
            int(m.group("tout")),
            int(m.group("cached") or 0),
        )
    m2 = _OLD_TOTAL_RE.search(text)
    if m2:
        total = int(m2.group(1))
        # 旧格式只有合计；in/out 暂记 0，由上层用合计回填
        return ObsUsage(0, 0, 0) if total <= 0 else ObsUsage(-total, 0, 0)
    return None


def _is_poc_tokens(ev: LiveEv) -> bool:
    if ev.kind != "tokens":
        return False
    if ev.source == "observer":
        return False
    pl = ev.phase_label.lower()
    return (not pl) or pl.startswith("poc")


def _window_events(
    events: list[LiveEv], started: datetime, finished: datetime
) -> list[LiveEv]:
    return [
        e
        for e in events
        if e.ts_hms and _in_window(e.ts_hms, started, finished)
    ]


def _sum_structured_observer(window: list[LiveEv]) -> ObsUsage | None:
    """新日志：kind=tokens source=observer，或 system 文案含 in=/out=。"""
    acc = ObsUsage()
    n = 0
    for ev in window:
        if ev.kind == "tokens" and ev.source == "observer":
            acc = acc.add(ObsUsage(ev.input, ev.output, ev.cached))
            n += 1
            continue
        u = _parse_confirm_usage(ev.text)
        if u is not None and u.input >= 0 and (u.input or u.output):
            # 新格式（非 sentinel）
            if "tokens in=" in ev.text:
                acc = acc.add(u)
                n += 1
    return acc if n else None


def _old_log_total(window: list[LiveEv]) -> int:
    total = 0
    for ev in window:
        if "Observer 确认" not in ev.text:
            continue
        if "tokens in=" in ev.text:
            continue
        m = _OLD_TOTAL_RE.search(ev.text)
        if m:
            total += int(m.group(1))
    return total


def _recover_from_inflated(
    window: list[LiveEv],
    *,
    obs_in: int,
    obs_out: int,
    obs_cached: int,
    worker_in: int,
    worker_out: int,
    worker_cached: int,
) -> ObsUsage | None:
    """old_obs - resume；resume = end_of_observer_rounds - first_round_at_interrupt。"""
    resumes = [
        i
        for i, e in enumerate(window)
        if "Observer 打断并 resume" in e.text
    ]
    if not resumes:
        return None

    e1: LiveEv | None = None
    for j in range(resumes[0] - 1, -1, -1):
        if _is_poc_tokens(window[j]):
            e1 = window[j]
            break
    if e1 is None:
        return None

    end_i, end_o, end_c = worker_in, worker_out, worker_cached
    conclude_at = None
    for i in range(resumes[0], len(window)):
        t = window[i].text
        if "进入 conclude" in t or "conclude 收尾" in t:
            conclude_at = i
            break
    if conclude_at is not None:
        for j in range(conclude_at - 1, resumes[0], -1):
            if _is_poc_tokens(window[j]):
                cand_i = window[j].input
                cand_o = window[j].output
                cand_c = window[j].cached
                # stream 有时吐会话累计；必须落在 [e1, worker] 内才可信
                if e1.input <= cand_i <= worker_in:
                    end_i, end_o, end_c = cand_i, cand_o, cand_c
                break

    ri = end_i - e1.input
    ro = end_o - e1.output
    rc = end_c - e1.cached
    if ri < 0 or ro < 0:
        return None
    li = obs_in - ri
    lo = obs_out - ro
    lc = max(0, obs_cached - max(0, rc))
    if li < 0 or lo < 0:
        return None
    return ObsUsage(li, lo, lc)


def _split_total(total: int, in_ratio: float) -> ObsUsage:
    tin = int(round(total * in_ratio))
    tout = max(0, total - tin)
    return ObsUsage(tin, tout, 0)


def _already_correct(run: PhaseRun) -> bool:
    total = int(run.tokens_observer_total or 0)
    tout = int(run.tokens_observer_output or 0)
    return 0 < total < _INFLATED_MIN and tout > 0


def _collect_in_ratios(db) -> float:
    ratios: list[float] = []
    rows = (
        db.query(PhaseRun)
        .filter(PhaseRun.phase == "poc", PhaseRun.tokens_observer_total.isnot(None))
        .all()
    )
    for run in rows:
        if not _already_correct(run):
            continue
        tin = int(run.tokens_observer_input or 0)
        tout = int(run.tokens_observer_output or 0)
        s = tin + tout
        if s > 0:
            ratios.append(tin / s)
    return float(median(ratios)) if ratios else 0.67


def backfill(*, apply: bool) -> dict:
    init_db()
    updated = 0
    skipped = 0
    failed = 0
    samples: list[dict] = []
    methods: dict[str, int] = {}

    with SessionLocal() as db:
        in_ratio = _collect_in_ratios(db)
        runs = (
            db.query(PhaseRun, Vulnerability)
            .join(Vulnerability, Vulnerability.id == PhaseRun.vulnerability_id)
            .filter(
                PhaseRun.phase == "poc",
                PhaseRun.tokens_observer_total.isnot(None),
                PhaseRun.tokens_observer_total > 0,
            )
            .order_by(PhaseRun.id)
            .all()
        )

        for run, vuln in runs:
            if _already_correct(run):
                skipped += 1
                continue

            started = _as_naive_utc(run.started_at)
            finished = _as_naive_utc(run.finished_at) or started
            if started is None or finished is None:
                failed += 1
                continue

            events = _load_events(vuln_live_events_path(vuln.job_id, vuln.id))
            window = _window_events(events, started, finished)

            usage: ObsUsage | None = None
            method = ""

            structured = _sum_structured_observer(window)
            if structured is not None and structured.total > 0:
                usage = structured
                method = "structured_log"

            if usage is None:
                obs_in = int(run.tokens_observer_input or 0)
                obs_out = int(run.tokens_observer_output or 0)
                obs_cached = int(run.tokens_observer_cached or 0)
                obs_total = int(run.tokens_observer_total or 0)
                # 已手工压成「合计塞进 input」的行：不能用 obs-resume
                collapsed = (
                    obs_total < _INFLATED_MIN
                    and obs_out == 0
                    and obs_in == obs_total
                )
                if not collapsed and obs_total >= _INFLATED_MIN:
                    recovered = _recover_from_inflated(
                        window,
                        obs_in=obs_in,
                        obs_out=obs_out,
                        obs_cached=obs_cached,
                        worker_in=int(run.tokens_input or 0),
                        worker_out=int(run.tokens_output or 0),
                        worker_cached=int(run.tokens_cached or 0),
                    )
                    log_total = _old_log_total(window)
                    if recovered is not None and (
                        log_total <= 0
                        or abs(recovered.total - log_total) <= 2
                    ):
                        usage = recovered
                        method = "subtract_resume"

            if usage is None:
                log_total = _old_log_total(window)
                # 新文案合计
                if log_total <= 0:
                    for ev in window:
                        u = _parse_confirm_usage(ev.text)
                        if u is not None and u.input < 0:
                            log_total += -u.input
                if log_total > 0:
                    usage = _split_total(log_total, in_ratio)
                    method = "log_total_ratio"

            if usage is None or usage.total <= 0:
                failed += 1
                continue

            row = {
                "run_id": run.id,
                "vuln_id": vuln.id,
                "identifier": vuln.identifier,
                "method": method,
                "before": {
                    "in": int(run.tokens_observer_input or 0),
                    "out": int(run.tokens_observer_output or 0),
                    "cached": int(run.tokens_observer_cached or 0),
                    "total": int(run.tokens_observer_total or 0),
                },
                "after": {
                    "in": usage.input,
                    "out": usage.output,
                    "cached": usage.cached,
                    "total": usage.total,
                },
            }
            if len(samples) < 30:
                samples.append(row)
            methods[method] = methods.get(method, 0) + 1

            if apply:
                run.tokens_observer_input = usage.input
                run.tokens_observer_output = usage.output
                run.tokens_observer_cached = usage.cached
                run.tokens_observer_total = usage.total
            updated += 1

        if apply:
            db.commit()

    return {
        "apply": apply,
        "in_ratio_fallback": round(in_ratio, 4),
        "updated": updated,
        "skipped_already_correct": skipped,
        "failed": failed,
        "methods": methods,
        "samples": samples,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--apply",
        action="store_true",
        help="写入数据库（默认只预览）",
    )
    args = parser.parse_args()
    result = backfill(apply=bool(args.apply))
    print(json.dumps(result, ensure_ascii=False, indent=2))
    if not args.apply:
        print("\n# dry-run 完成；加 --apply 才会写入", file=sys.stderr)


if __name__ == "__main__":
    main()
