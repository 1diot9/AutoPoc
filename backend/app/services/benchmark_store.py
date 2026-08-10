"""Benchmark 套件 / 队列持久化与校验。"""

from __future__ import annotations

import json
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session, joinedload

from ..models import Vulnerability
from . import paths

SUITE_TYPES = ("custom", "comprehensive", "memory")  # 兼容旧预设；新建默认 custom


def _utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _read_json(path: Path, default: Any) -> Any:
    if not path.is_file():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


def _write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )


def new_id(prefix: str = "") -> str:
    raw = uuid.uuid4().hex
    return f"{prefix}{raw}" if prefix else raw


def group_by_component(
    db: Session, vuln_ids: list[int]
) -> tuple[dict[str, list[Vulnerability]], list[str]]:
    """按 component 分组；返回 (groups, warnings)。跳过 benchmark/closed_source。"""
    warnings: list[str] = []
    if not vuln_ids:
        return {}, ["未选择漏洞"]
    rows = (
        db.query(Vulnerability)
        .options(joinedload(Vulnerability.job))
        .filter(Vulnerability.id.in_(vuln_ids))
        .all()
    )
    by_id = {r.id: r for r in rows}
    missing = [vid for vid in vuln_ids if vid not in by_id]
    if missing:
        warnings.append(f"漏洞不存在：{missing}")
    groups: dict[str, list[Vulnerability]] = {}
    for vid in vuln_ids:
        v = by_id.get(vid)
        if v is None:
            continue
        if v.job and v.job.mode == "benchmark":
            warnings.append(f"{v.identifier}: 不可选用 benchmark 克隆")
            continue
        if v.job and v.job.mode == "closed_source":
            warnings.append(f"{v.identifier}: 闭源漏洞不支持跑分")
            continue
        key = (v.component or "").strip() or "unknown"
        groups.setdefault(key, []).append(v)
    return groups, warnings


def validate_suite_selection(
    db: Session, *, suite_type: str | None = None, vuln_ids: list[int]
) -> tuple[bool, list[str], dict[str, list[int]]]:
    """校验选题；返回 (ok, messages, component→ids)。

    类型可选（自定义预设）；仅要求至少一条可用开源漏洞。
    """
    st = str(suite_type or "custom").strip().lower() or "custom"
    if st not in SUITE_TYPES:
        # 允许任意自定义标签，统一归一为 custom 逻辑
        st = "custom"
    groups, warnings = group_by_component(db, vuln_ids)
    errors: list[str] = [
        w for w in warnings if "不存在" in w or "不可选用" in w or "闭源" in w
    ]
    if not vuln_ids:
        errors.append("请至少选择一条漏洞")

    seen: set[int] = set()
    ordered_groups: dict[str, list[int]] = {}
    for vid in vuln_ids:
        if vid in seen:
            continue
        seen.add(vid)
        for comp, vs in groups.items():
            if any(v.id == vid for v in vs):
                ordered_groups.setdefault(comp, []).append(vid)
                break

    if not ordered_groups and vuln_ids and not errors:
        errors.append("没有可用的开源漏洞（已排除闭源 / benchmark 克隆）")

    ok = not errors and bool(ordered_groups)
    return ok, ([] if ok else errors), ordered_groups


def list_suites() -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for path in sorted(paths.benchmark_suites_dir().glob("*.json")):
        data = _read_json(path, None)
        if isinstance(data, dict) and data.get("id"):
            out.append(data)
    out.sort(key=lambda s: str(s.get("updated_at") or s.get("created_at") or ""), reverse=True)
    return out


def get_suite(suite_id: str) -> dict[str, Any] | None:
    data = _read_json(paths.benchmark_suite_path(suite_id), None)
    return data if isinstance(data, dict) else None


def save_suite(data: dict[str, Any]) -> dict[str, Any]:
    suite_id = str(data.get("id") or new_id("suite-"))
    now = _utc_iso()
    payload = {
        **data,
        "id": suite_id,
        "updated_at": now,
        "created_at": data.get("created_at") or now,
    }
    _write_json(paths.benchmark_suite_path(suite_id), payload)
    return payload


def delete_suite(suite_id: str) -> bool:
    path = paths.benchmark_suite_path(suite_id)
    if not path.is_file():
        return False
    path.unlink(missing_ok=True)
    return True


def load_queue() -> list[dict[str, Any]]:
    data = _read_json(paths.benchmark_queue_path(), {"items": []})
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        items = data.get("items")
        return list(items) if isinstance(items, list) else []
    return []


def save_queue(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    cleaned: list[dict[str, Any]] = []
    for raw in items:
        if not isinstance(raw, dict):
            continue
        item = {
            "id": str(raw.get("id") or new_id("q-")),
            "suite_id": str(raw.get("suite_id") or ""),
            "label": str(raw.get("label") or "") or None,
            "switches": normalize_switches(raw.get("switches")),
        }
        if not item["suite_id"]:
            continue
        cleaned.append(item)
    _write_json(paths.benchmark_queue_path(), {"items": cleaned, "updated_at": _utc_iso()})
    return cleaned


def normalize_switches(raw: Any) -> dict[str, bool]:
    src = raw if isinstance(raw, dict) else {}
    return {
        "docker_memory": bool(src.get("docker_memory", True)),
        "poc_memory": bool(src.get("poc_memory", True)),
        "reviewer": bool(src.get("reviewer", True)),
        "observer": bool(src.get("observer", True)),
    }


def load_active() -> dict[str, Any] | None:
    data = _read_json(paths.benchmark_active_path(), None)
    return data if isinstance(data, dict) else None


def save_active(data: dict[str, Any] | None) -> None:
    path = paths.benchmark_active_path()
    if data is None:
        path.unlink(missing_ok=True)
        return
    _write_json(path, data)


def list_runs(*, limit: int = 50) -> list[dict[str, Any]]:
    """列出跑分摘要；同 batch 的成员尽量齐全，避免结果页对比被分页截断。"""
    root = paths.benchmark_runs_dir()
    if not root.is_dir():
        return []

    by_dir: list[tuple[str, dict[str, Any]]] = []
    for d in sorted(root.iterdir(), key=lambda p: p.name, reverse=True):
        if not d.is_dir():
            continue
        summary = _read_json(d / "summary.json", None)
        if isinstance(summary, dict):
            by_dir.append((d.name, summary))
        else:
            manifest = _read_json(d / "manifest.json", None)
            if isinstance(manifest, dict):
                by_dir.append(
                    (
                        d.name,
                        {
                            "run_id": d.name,
                            "status": "unknown",
                            **{
                                k: manifest.get(k)
                                for k in (
                                    "suite_id",
                                    "suite_type",
                                    "switches",
                                    "batch_id",
                                    "queue_index",
                                    "queue_total",
                                    "mode",
                                    "label",
                                    "suite_name",
                                )
                            },
                        },
                    )
                )

    if not by_dir:
        return []

    primary = by_dir[: max(1, limit)]
    batch_ids = {
        str(s.get("batch_id") or "").strip()
        for _, s in primary
        if str(s.get("batch_id") or "").strip()
    }
    if not batch_ids:
        return [s for _, s in primary]

    included = {name for name, _ in primary}
    extras: list[dict[str, Any]] = []
    for name, summary in by_dir[limit:]:
        bid = str(summary.get("batch_id") or "").strip()
        if bid and bid in batch_ids and name not in included:
            extras.append(summary)
            included.add(name)

    runs = [s for _, s in primary] + extras
    # 保持整体按 started_at / run_id 新→旧；同 batch 在前端再按 queue_index 排
    runs.sort(
        key=lambda s: str(s.get("started_at") or s.get("run_id") or ""),
        reverse=True,
    )
    return runs


def get_run(run_id: str) -> dict[str, Any] | None:
    summary = _read_json(paths.benchmark_run_summary_path(run_id), None)
    if not isinstance(summary, dict):
        return None
    results_dir = paths.benchmark_run_results_dir(run_id)
    results: list[dict[str, Any]] = []
    if results_dir.is_dir():
        for p in sorted(results_dir.glob("*.json")):
            item = _read_json(p, None)
            if isinstance(item, dict):
                results.append(item)
    results = rehydrate_results_tokens_detail(results)
    summary = {**summary, "results": results}
    # 旧 summary 可能只有扁平 tokens_*；用结果重算（含 roles/phases IO）
    if results:
        totals = summary.get("totals")
        need_detail = not (
            isinstance(totals, dict)
            and isinstance(totals.get("tokens_detail"), dict)
            and isinstance((totals.get("tokens_detail") or {}).get("roles"), dict)
        )
        if need_detail or not isinstance(totals, dict):
            summary["totals"] = aggregate_run_totals(results)
    manifest = _read_json(paths.benchmark_run_manifest_path(run_id), None)
    if isinstance(manifest, dict):
        summary["manifest"] = manifest
    return enrich_run_vuln_statuses(summary)


def rehydrate_results_tokens_detail(
    results: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """旧结果只有扁平 tokens_*；从 PhaseRun 补全 input/output/cached。

    Codex / phase_runs 一直区分 IO；benchmark results 落盘在 tokens_detail
    引入前只写了阶段合计。读 API 时按 clone_id 从库回填，不改磁盘文件。
    """
    missing: list[tuple[int, int]] = []  # (index, clone_id)
    for i, row in enumerate(results):
        if not isinstance(row, dict):
            continue
        detail = row.get("tokens_detail")
        if isinstance(detail, dict) and isinstance(detail.get("roles"), dict):
            continue
        try:
            cid = int(row.get("clone_id"))
        except (TypeError, ValueError):
            continue
        missing.append((i, cid))
    if not missing:
        return results

    out = [dict(r) if isinstance(r, dict) else r for r in results]
    try:
        from ..models import SessionLocal
        from .metrics import phase_tokens_detail

        with SessionLocal() as db:
            for i, cid in missing:
                detail = phase_tokens_detail(db, cid)
                total_io = detail.get("total") if isinstance(detail, dict) else None
                if not (
                    isinstance(total_io, dict) and int(total_io.get("total") or 0) > 0
                ):
                    # PhaseRun 已清：保留磁盘扁平字段，交给 aggregate 兼容合成
                    continue
                row = out[i]
                assert isinstance(row, dict)
                row["tokens_detail"] = detail
                phases = detail.get("phases") if isinstance(detail, dict) else {}
                if isinstance(phases, dict):
                    row["tokens_docker"] = int(
                        (phases.get("docker") or {}).get("total") or 0
                    )
                    row["tokens_poc"] = int(
                        (phases.get("poc") or {}).get("total") or 0
                    )
                    row["tokens_review"] = int(
                        (phases.get("review") or {}).get("total") or 0
                    )
                    row["tokens_observer"] = int(
                        (phases.get("observer") or {}).get("total") or 0
                    )
                row["tokens_total"] = int(total_io.get("total") or 0)
    except Exception:  # noqa: BLE001
        return results
    return out


def enrich_run_vuln_statuses(data: dict[str, Any]) -> dict[str, Any]:
    """用 DB 中克隆漏洞的实时 status 刷新 summary/active 的 vulns 列表。"""
    vulns = data.get("vulns")
    if not isinstance(vulns, list) or not vulns:
        # 回退 manifest
        manifest = data.get("manifest")
        if isinstance(manifest, dict) and isinstance(manifest.get("vulns"), list):
            vulns = list(manifest["vulns"])
        else:
            return data
    ids: list[int] = []
    for row in vulns:
        if not isinstance(row, dict):
            continue
        try:
            ids.append(int(row.get("clone_id")))
        except (TypeError, ValueError):
            continue
    if not ids:
        return data
    try:
        from ..models import SessionLocal, Vulnerability

        with SessionLocal() as db:
            rows = (
                db.query(Vulnerability.id, Vulnerability.status)
                .filter(Vulnerability.id.in_(ids))
                .all()
            )
            live = {int(i): str(s or "") for i, s in rows}
    except Exception:  # noqa: BLE001
        return data

    # results 终态优先覆盖
    by_result: dict[int, dict[str, Any]] = {}
    for r in data.get("results") or []:
        if isinstance(r, dict) and r.get("clone_id") is not None:
            try:
                by_result[int(r["clone_id"])] = r
            except (TypeError, ValueError):
                pass

    refreshed: list[dict[str, Any]] = []
    for row in vulns:
        if not isinstance(row, dict):
            continue
        item = dict(row)
        try:
            cid = int(item.get("clone_id"))
        except (TypeError, ValueError):
            refreshed.append(item)
            continue
        if cid in by_result:
            res = by_result[cid]
            item["status"] = str(res.get("status") or live.get(cid) or item.get("status") or "")
            item["success"] = res.get("success")
        elif cid in live and live[cid]:
            item["status"] = live[cid]
        refreshed.append(item)
    out = {**data, "vulns": refreshed}
    return out


def patch_active_vuln_status(
    run_id: str, clone_id: int, *, status: str, success: bool | None = None
) -> None:
    """更新 active.json / summary.json 中单条漏洞状态（供跑分过程刷新下拉）。"""
    active = load_active()
    if isinstance(active, dict) and str(active.get("run_id") or "") == run_id:
        vulns = active.get("vulns")
        if isinstance(vulns, list):
            changed = False
            for row in vulns:
                if not isinstance(row, dict):
                    continue
                try:
                    if int(row.get("clone_id")) != int(clone_id):
                        continue
                except (TypeError, ValueError):
                    continue
                row["status"] = status
                if success is not None:
                    row["success"] = success
                changed = True
                break
            if changed:
                save_active(active)

    summary = _read_json(paths.benchmark_run_summary_path(run_id), None)
    if isinstance(summary, dict) and isinstance(summary.get("vulns"), list):
        changed = False
        for row in summary["vulns"]:
            if not isinstance(row, dict):
                continue
            try:
                if int(row.get("clone_id")) != int(clone_id):
                    continue
            except (TypeError, ValueError):
                continue
            row["status"] = status
            if success is not None:
                row["success"] = success
            changed = True
            break
        if changed:
            write_run_summary(run_id, summary)


def write_run_manifest(run_id: str, data: dict[str, Any]) -> None:
    _write_json(paths.benchmark_run_manifest_path(run_id), data)


def write_run_summary(run_id: str, data: dict[str, Any]) -> None:
    _write_json(paths.benchmark_run_summary_path(run_id), data)


def write_vuln_result(run_id: str, clone_id: int, data: dict[str, Any]) -> None:
    _write_json(paths.benchmark_run_result_path(run_id, clone_id), data)


def summarize_failures(results: list[dict[str, Any]]) -> dict[str, int]:
    counts: Counter[str] = Counter()
    for r in results:
        for reason in r.get("failure_reasons") or []:
            counts[str(reason)] += 1
        if r.get("success") and r.get("review_forced_pass"):
            counts["review_forced_pass"] += 1
    return dict(counts)


def _empty_token_io() -> dict[str, int]:
    return {"input": 0, "output": 0, "cached": 0, "total": 0}


def _merge_token_io(dst: dict[str, int], src: Any) -> None:
    if not isinstance(src, dict):
        return
    dst["input"] += int(src.get("input") or 0)
    dst["output"] += int(src.get("output") or 0)
    dst["cached"] += int(src.get("cached") or 0)
    dst["total"] = int(dst["input"]) + int(dst["output"])


def failures_by_vuln(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """每个漏洞的失败原因明细（成功且无原因也保留空列表，便于前端对齐）。"""
    out: list[dict[str, Any]] = []
    for r in results:
        reasons = [str(x) for x in (r.get("failure_reasons") or [])]
        out.append(
            {
                "clone_id": r.get("clone_id"),
                "source_id": r.get("source_id"),
                "identifier": r.get("identifier"),
                "component": r.get("component"),
                "status": r.get("status"),
                "success": bool(r.get("success")),
                "failure_reasons": reasons,
            }
        )
    return out


def aggregate_run_totals(results: list[dict[str, Any]]) -> dict[str, Any]:
    n = len(results)
    ok = sum(1 for r in results if r.get("success"))
    dur = sum(float(r.get("duration_total_s") or 0) for r in results)
    tok = sum(int(r.get("tokens_total") or 0) for r in results)

    tokens_by_role = {
        "worker": _empty_token_io(),
        "reviewer": _empty_token_io(),
        "observer": _empty_token_io(),
    }
    tokens_by_phase = {
        "docker": _empty_token_io(),
        "poc": _empty_token_io(),
        "review": _empty_token_io(),
        "observer": _empty_token_io(),
    }
    tokens_total_io = _empty_token_io()
    for r in results:
        detail = r.get("tokens_detail")
        if isinstance(detail, dict):
            roles = detail.get("roles") if isinstance(detail.get("roles"), dict) else {}
            phases = detail.get("phases") if isinstance(detail.get("phases"), dict) else {}
            for key, bucket in tokens_by_role.items():
                _merge_token_io(bucket, roles.get(key))
            for key, bucket in tokens_by_phase.items():
                _merge_token_io(bucket, phases.get(key))
            _merge_token_io(tokens_total_io, detail.get("total"))
        else:
            # 兼容旧结果：只有阶段合计
            tokens_by_phase["docker"]["total"] += int(r.get("tokens_docker") or 0)
            tokens_by_phase["poc"]["total"] += int(r.get("tokens_poc") or 0)
            tokens_by_phase["review"]["total"] += int(r.get("tokens_review") or 0)
            tokens_by_phase["observer"]["total"] += int(r.get("tokens_observer") or 0)
            tokens_by_role["worker"]["total"] = (
                tokens_by_phase["docker"]["total"] + tokens_by_phase["poc"]["total"]
            )
            tokens_by_role["reviewer"]["total"] = tokens_by_phase["review"]["total"]
            tokens_by_role["observer"]["total"] = tokens_by_phase["observer"]["total"]
            tokens_total_io["total"] = tok

    if not tokens_total_io["total"] and tok:
        tokens_total_io["total"] = tok

    return {
        "vuln_count": n,
        "success_count": ok,
        "fail_count": n - ok,
        "success_rate": round(ok / n, 4) if n else 0.0,
        "duration_total_s": round(dur, 2),
        "duration_avg_s": round(dur / n, 2) if n else 0.0,
        "tokens_total": tok,
        "tokens_avg": int(tok / n) if n else 0,
        "tokens_detail": {
            "total": tokens_total_io,
            "roles": tokens_by_role,
            "phases": tokens_by_phase,
        },
        "failure_counts": summarize_failures(results),
        "failures_by_vuln": failures_by_vuln(results),
    }
