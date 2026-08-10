#!/usr/bin/env python3
"""从 live.events.jsonl 回填 PhaseRun 的 tokens_input / tokens_output / tokens_total。

历史阶段多数未落库 token，但漏洞 live 事件里常有 kind=tokens（含 input/output）。
缓存命中（cached）旧事件没有该字段，无法回填。

用法:
  python scripts/metrics/backfill_phase_tokens.py              # dry-run
  python scripts/metrics/backfill_phase_tokens.py --apply      # 写入 DB
  python scripts/metrics/backfill_phase_tokens.py --apply --status completed
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BACKEND = ROOT / "backend"
sys.path.insert(0, str(BACKEND))

from app.models import PhaseRun, SessionLocal, Vulnerability, init_db  # noqa: E402
from app.services.paths import vuln_live_events_path  # noqa: E402

_CST = timezone(timedelta(hours=8))
_UTC = timezone.utc
_PHASES = frozenset({"docker", "poc", "review"})
_SLACK = timedelta(seconds=90)


@dataclass
class TokenEv:
    phase: str
    input: int
    output: int
    cached: int
    ts_hms: str
    raw_label: str


def _phase_from_label(label: str) -> str | None:
    head = (label or "").split(":", 1)[0].strip().lower()
    if head in _PHASES:
        return head
    return None


def _parse_events(path: Path) -> list[TokenEv]:
    if not path.is_file():
        return []
    out: list[TokenEv] = []
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict) or obj.get("kind") != "tokens":
            continue
        phase = _phase_from_label(str(obj.get("phase_label") or ""))
        if not phase:
            continue
        ts = str(obj.get("ts") or "").strip()
        if len(ts.split(":")) != 3:
            continue
        try:
            tin = int(obj.get("input") or 0)
            tout = int(obj.get("output") or 0)
            tcached = int(obj.get("cached") or 0)
        except (TypeError, ValueError):
            continue
        if tin <= 0 and tout <= 0:
            continue
        out.append(
            TokenEv(
                phase=phase,
                input=tin,
                output=tout,
                cached=tcached,
                ts_hms=ts,
                raw_label=str(obj.get("phase_label") or ""),
            )
        )
    return out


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


def _event_in_run_window(ev: TokenEv, started: datetime, finished: datetime) -> bool:
    """live ts 只有 HH:MM:SS（CST）；用 run 起止日期候选对齐到 UTC。"""
    days = {started.date(), finished.date()}
    # 跨日边界再扩一天
    days.add((started - timedelta(days=1)).date())
    days.add((finished + timedelta(days=1)).date())
    lo = started - _SLACK
    hi = finished + _SLACK
    for d in days:
        utc = _event_utc_on_date(ev.ts_hms, datetime(d.year, d.month, d.day))
        if utc is None:
            continue
        if lo <= utc <= hi:
            return True
    return False


def _run_missing_tokens(run: PhaseRun) -> bool:
    if run.tokens_input or run.tokens_output or run.tokens_total:
        return False
    return True


def backfill(*, apply: bool, status: str | None) -> dict:
    init_db()
    updated = 0
    scanned_vulns = 0
    scanned_runs = 0
    skipped_has_tokens = 0
    unmatched_events = 0
    no_events = 0
    samples: list[dict] = []

    with SessionLocal() as db:
        q = db.query(Vulnerability)
        if status:
            q = q.filter(Vulnerability.status == status)
        vulns = q.order_by(Vulnerability.id).all()

        for vuln in vulns:
            events = _parse_events(vuln_live_events_path(vuln.job_id, vuln.id))
            if not events:
                no_events += 1
                continue
            scanned_vulns += 1
            runs = (
                db.query(PhaseRun)
                .filter(
                    PhaseRun.vulnerability_id == vuln.id,
                    PhaseRun.phase.in_(tuple(_PHASES)),
                )
                .order_by(PhaseRun.id)
                .all()
            )
            used: set[int] = set()
            for run in runs:
                scanned_runs += 1
                if not _run_missing_tokens(run):
                    skipped_has_tokens += 1
                    continue
                started = _as_naive_utc(run.started_at)
                finished = _as_naive_utc(run.finished_at) or started
                if started is None or finished is None:
                    continue
                tin = tout = tcached = 0
                matched_idx: list[int] = []
                for i, ev in enumerate(events):
                    if i in used:
                        continue
                    if ev.phase != run.phase:
                        continue
                    if not _event_in_run_window(ev, started, finished):
                        continue
                    tin += ev.input
                    tout += ev.output
                    tcached += ev.cached
                    matched_idx.append(i)
                if not matched_idx or (tin <= 0 and tout <= 0):
                    continue
                for i in matched_idx:
                    used.add(i)
                total = tin + tout
                row = {
                    "vuln_id": vuln.id,
                    "identifier": vuln.identifier,
                    "run_id": run.id,
                    "phase": run.phase,
                    "status": run.status,
                    "input": tin,
                    "output": tout,
                    "cached": tcached,
                    "total": total,
                    "events": len(matched_idx),
                }
                if len(samples) < 12:
                    samples.append(row)
                if apply:
                    run.tokens_input = tin
                    run.tokens_output = tout
                    run.tokens_total = total
                    if tcached > 0:
                        run.tokens_cached = tcached
                updated += 1
            unmatched_events += sum(1 for i in range(len(events)) if i not in used)

        if apply:
            db.commit()

    return {
        "apply": apply,
        "status_filter": status,
        "vulns_with_token_events": scanned_vulns,
        "vulns_without_token_events": no_events,
        "runs_scanned": scanned_runs,
        "runs_already_had_tokens": skipped_has_tokens,
        "runs_updated": updated,
        "unmatched_token_events": unmatched_events,
        "samples": samples,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--apply",
        action="store_true",
        help="写入数据库（默认只预览）",
    )
    parser.add_argument(
        "--status",
        default="completed",
        help="只处理该状态漏洞（默认 completed；传空字符串处理全部）",
    )
    args = parser.parse_args()
    status = (args.status or "").strip() or None
    result = backfill(apply=bool(args.apply), status=status)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    if not args.apply:
        print("\n# dry-run 完成；加 --apply 才会写入", file=sys.stderr)


if __name__ == "__main__":
    main()
