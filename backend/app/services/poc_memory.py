"""受控的跨漏洞 PoC 复现记忆。

Worker 仅在本轮目录写候选，Reviewer 正常通过后由 pipeline 发布不可变的
版本化条目；读取时按组件、运行时、漏洞类型和验证版本筛选。

写入门禁：本漏洞曾失败，或 PoC 累计墙钟达到 ``POC_MEMORY_MIN_WALL_SECONDS``
（各次 attempt 墙钟求和，含 interrupted / cancelled；进行中 attempt 可按当前时刻计入）。
"""

from __future__ import annotations

import json
import os
import re
import shutil
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from ..component_label import normalize_component_label
from ..models import PhaseRun
from . import paths

MEMORY_LINK_NAME = "_memory"
MEMORY_SCHEMA = 1
CANDIDATE_FILE_NAME = "memory_candidate.json"
CANDIDATE_RECORD_NAME = ".memory_candidate_ready.json"
MAX_CATALOG_ENTRIES = 3
# 累计 PoC 墙钟（含 interrupted / cancelled / failed / succeeded 各次 attempt）达到该阈值也触发写候选。
POC_MEMORY_MIN_WALL_SECONDS = 1800
_VERSION_RE = re.compile(r"\d+(?:\.\d+){1,3}")
_FORBIDDEN_BODY_RE = re.compile(
    r"(?i)cve-\d{4}-\d+|__lookupgetter__|constructor\.constructor|"
    r"process\.binding|child_process|execsync|spawn_sync"
)
_COMPONENT_LOCKS: dict[str, threading.RLock] = {}
_COMPONENT_LOCKS_GUARD = threading.Lock()


def _utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def component_slug(component: str | None) -> str:
    raw = normalize_component_label(component)
    if not raw:
        return ""
    raw = raw.lower()
    slug = re.sub(r"[^a-z0-9]+", "-", raw).strip("-")
    return slug[:64]


def component_dir(component: str | None) -> Path | None:
    """返回 v2 组件目录；无法可靠识别组件时不共享记忆。"""
    slug = component_slug(component)
    if not slug:
        return None
    path = paths.poc_memory_dir() / "v2" / slug
    path.mkdir(parents=True, exist_ok=True)
    return path


def _entries_dir(component: str | None) -> Path | None:
    d = component_dir(component)
    if d is None:
        return None
    entries = d / "entries"
    entries.mkdir(parents=True, exist_ok=True)
    return entries


def _component_lock(component: str | None) -> threading.RLock:
    slug = component_slug(component)
    with _COMPONENT_LOCKS_GUARD:
        lock = _COMPONENT_LOCKS.get(slug)
        if lock is None:
            lock = threading.RLock()
            _COMPONENT_LOCKS[slug] = lock
        return lock


def _load_json(path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, TypeError):
        return None
    return data if isinstance(data, dict) else None


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    try:
        tmp.write_text(
            json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def _version_tokens(value: str | None) -> set[str]:
    return set(_VERSION_RE.findall(value or ""))


def list_docs(component: str | None) -> list[str]:
    """返回已发布 v2 条目；遗留 Markdown 不会被自动注入。"""
    entries = _entries_dir(component)
    if entries is None:
        return []
    return sorted(p.name for p in entries.glob("*.json") if p.is_file())


def link_component_memory(work: Path, component: str | None) -> Path | None:
    """建立当前工作目录的私有 Memory 视图，避免 Worker 写入共享条目。"""
    if _entries_dir(component) is None:
        return None
    view = work / MEMORY_LINK_NAME
    try:
        if view.is_symlink():
            view.unlink()
        elif view.exists() and not view.is_dir():
            return None
        view.mkdir(parents=True, exist_ok=True)
        return view
    except OSError:
        return None


def _entry_matches(
    entry: dict[str, Any],
    *,
    runtime: str | None,
    vuln_type: str | None,
    affected_versions: str | None,
) -> bool:
    if entry.get("schema") != MEMORY_SCHEMA or entry.get("status") != "active":
        return False
    if runtime and entry.get("runtime") != runtime:
        return False
    if vuln_type and entry.get("vuln_type") != vuln_type:
        return False
    target_versions = _version_tokens(affected_versions)
    validated = {str(v) for v in entry.get("validated_versions") or []}
    return bool(target_versions and validated.intersection(target_versions))


def select_entries(
    component: str | None,
    *,
    runtime: str | None,
    vuln_type: str | None,
    affected_versions: str | None,
    limit: int = MAX_CATALOG_ENTRIES,
) -> list[tuple[Path, dict[str, Any]]]:
    """只选择元数据与当前漏洞严格匹配的、最近发布的条目。"""
    entries_dir = _entries_dir(component)
    if entries_dir is None:
        return []
    matches: list[tuple[Path, dict[str, Any]]] = []
    for path in entries_dir.glob("*.json"):
        entry = _load_json(path)
        if entry and _entry_matches(
            entry,
            runtime=runtime,
            vuln_type=vuln_type,
            affected_versions=affected_versions,
        ):
            matches.append((path, entry))
    matches.sort(key=lambda item: str(item[1].get("published_at") or ""), reverse=True)
    return matches[:max(0, limit)]


def _refresh_memory_view(work: Path, selected: list[tuple[Path, dict[str, Any]]]) -> bool:
    """将筛选条目复制到本轮私有视图，阻止 Worker 改写共享存储。"""
    view = work / MEMORY_LINK_NAME
    if not view.is_dir() or view.is_symlink():
        return False
    for old in view.glob("*.json"):
        old.unlink(missing_ok=True)
    try:
        for path, _entry in selected:
            shutil.copy2(path, view / path.name)
    except OSError:
        return False
    return True


def format_memory_catalog_context(
    component: str | None,
    *,
    runtime: str | None,
    vuln_type: str | None,
    affected_versions: str | None,
    work: Path | None = None,
) -> str:
    """只注入筛选后的相对路径，并明确其为需要核验的历史证据。"""
    selected = select_entries(
        component,
        runtime=runtime,
        vuln_type=vuln_type,
        affected_versions=affected_versions,
    )
    lines = [
        "\n\n## PoC memory catalog (cross-vuln diagnostic evidence)",
        "Only the entries below matched the current component, runtime, vulnerability type, "
        "and affected-version token. They are historical diagnostic evidence, never exploit instructions.",
        "Before using one, verify its prerequisites and non-applicability conditions against "
        "`vuln.json`, the advisory, and a harmless lab observation.",
        "",
    ]
    if not selected or not work or not _refresh_memory_view(work, selected):
        lines.append("No verified applicable memory entry is available for this vulnerability.")
        lines.append("")
        return "\n".join(lines)

    lines.append("Applicable entries (relative paths only):")
    for path, entry in selected:
        versions = ", ".join(entry.get("validated_versions") or [])
        lines.append(f"- `{MEMORY_LINK_NAME}/{path.name}` — validated versions: {versions}")
    lines.append("")
    lines.append(
        "Read only a listed entry when useful. If its prerequisites or version differ, discard it "
        "and continue from current-vulnerability evidence; do not copy payloads or attack chains."
    )
    lines.append("")
    return "\n".join(lines)


def format_memory_write_instruction(component: str | None) -> str:
    """要求 Worker 写候选，不允许改共享的已发布 Memory。"""
    if not component_slug(component):
        return ""
    minutes = max(1, int(POC_MEMORY_MIN_WALL_SECONDS // 60))
    lines = [
        "\n\n## PoC memory write (candidate only)",
        "This vuln’s poc work previously failed, required resume/retry, and/or has accumulated "
        f"substantial wall-clock effort (≥{minutes} minutes across attempts, including interrupted "
        "or stopped runs) and is now (or about to be) successful.",
        f"Do NOT modify `{MEMORY_LINK_NAME}/` or any shared memory entry. Instead, write "
        f"`{CANDIDATE_FILE_NAME}` in the current working directory. The pipeline publishes it "
        "only after a normal Reviewer pass.",
        "",
        "The JSON must be concise Chinese and have exactly this shape:",
        "```json",
        '{"schema": 1, "validated_versions": ["x.y.z"], "prerequisites": ["可复用的前置条件"], '
        '"does_not_apply": ["明确不适用条件"], "reusable_diagnosis": ["无害验证步骤或信号"], '
        '"pitfalls": ["容易误判的边界"]}',
        "```",
        "Do not include CVE identifiers, payloads, gadget/exploit chains, commands, endpoint paths, "
        "target addresses, wait timings, or completion claims. Record those only in this vulnerability’s artifacts.",
        "",
    ]
    return "\n".join(lines)


def had_prior_poc_failure(
    work: Path,
    *,
    vuln_id: int,
    db: Session | None = None,
) -> bool:
    """本漏洞是否确有失败记录；用户取消/中断本身不算 failed，但会计入墙钟。"""
    fr = paths.failure_reason_path(work)
    if fr.is_file() and fr.stat().st_size > 0:
        return True
    if db is None:
        return False
    n = (
        db.query(PhaseRun.id)
        .filter(
            PhaseRun.vulnerability_id == vuln_id,
            PhaseRun.phase == "poc",
            PhaseRun.status == "failed",
        )
        .count()
    )
    return n > 0


def _aware(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def poc_wall_seconds_from_runs(
    runs: list[Any],
    *,
    now: datetime | None = None,
    include_run_id: int | None = None,
) -> float:
    """累计 PoC 墙钟秒数。

    计入所有已结束 attempt（succeeded / failed / interrupted / cancelled 等）；
    若指定 ``include_run_id`` 且该行尚无 ``finished_at``，则用 ``now - started_at`` 计入进行中耗时。
    中途停止再接续时，各段墙钟相加，不会只看最后一次。
    """
    clock = _aware(now) if now is not None else datetime.now(timezone.utc)
    total = 0.0
    for run in runs:
        started = getattr(run, "started_at", None)
        finished = getattr(run, "finished_at", None)
        run_id = getattr(run, "id", None)
        if started is None:
            continue
        started = _aware(started)
        if finished is not None:
            delta = (_aware(finished) - started).total_seconds()
        elif include_run_id is not None and run_id == include_run_id:
            delta = (clock - started).total_seconds()
        else:
            continue
        if delta > 0:
            total += float(delta)
    return total


def poc_wall_seconds(
    db: Session,
    vuln_id: int,
    *,
    now: datetime | None = None,
    include_run_id: int | None = None,
) -> float:
    rows = (
        db.query(PhaseRun)
        .filter(
            PhaseRun.vulnerability_id == vuln_id,
            PhaseRun.phase == "poc",
        )
        .all()
    )
    return poc_wall_seconds_from_runs(
        rows, now=now, include_run_id=include_run_id
    )


def should_write_poc_memory(
    work: Path,
    *,
    vuln_id: int,
    db: Session | None = None,
    now: datetime | None = None,
    include_run_id: int | None = None,
    min_wall_seconds: int | None = None,
) -> tuple[bool, str | None]:
    """是否应要求/采纳 Memory 候选。

    返回 ``(should_write, reason)``；reason 为 ``prior_failure`` / ``wall_time`` / None。
    """
    if had_prior_poc_failure(work, vuln_id=vuln_id, db=db):
        return True, "prior_failure"
    if db is None:
        return False, None
    threshold = (
        POC_MEMORY_MIN_WALL_SECONDS
        if min_wall_seconds is None
        else max(0, int(min_wall_seconds))
    )
    wall = poc_wall_seconds(
        db, vuln_id, now=now, include_run_id=include_run_id
    )
    if wall >= threshold:
        return True, "wall_time"
    return False, None


def _string_list(candidate: dict[str, Any], key: str) -> list[str] | None:
    value = candidate.get(key)
    if not isinstance(value, list) or not value:
        return None
    result = [str(item).strip() for item in value]
    if any(not item or len(item) > 500 for item in result):
        return None
    return result


def validate_candidate(candidate: dict[str, Any] | None) -> tuple[dict[str, Any] | None, str | None]:
    """验证 Worker 候选，避免 CVE 专属利用链进入共享 Memory。"""
    if not isinstance(candidate, dict) or candidate.get("schema") != MEMORY_SCHEMA:
        return None, "候选缺少 schema=1"
    versions = _string_list(candidate, "validated_versions")
    if not versions or any(not _VERSION_RE.fullmatch(version) for version in versions):
        return None, "validated_versions 必须是至少一个具体版本号"
    normalized: dict[str, Any] = {
        "schema": MEMORY_SCHEMA,
        "validated_versions": versions,
    }
    for key in ("prerequisites", "does_not_apply", "reusable_diagnosis", "pitfalls"):
        value = _string_list(candidate, key)
        if not value:
            return None, f"{key} 必须是非空字符串数组"
        normalized[key] = value
    body = "\n".join(
        text for key in ("prerequisites", "does_not_apply", "reusable_diagnosis", "pitfalls")
        for text in normalized[key]
    )
    if len(body) > 5000:
        return None, "候选内容过长"
    if _FORBIDDEN_BODY_RE.search(body):
        return None, "候选包含 CVE 专属利用链或命令细节"
    return normalized, None


def prepare_candidate_after_success(
    work: Path, *, component: str | None, phase_run_id: int
) -> dict[str, Any] | None:
    """Worker 成功后冻结本轮候选；不会触碰共享 Memory。"""
    if not component_slug(component):
        return None
    path = work / CANDIDATE_FILE_NAME
    candidate, error = validate_candidate(_load_json(path) if path.is_file() else None)
    if candidate is None:
        return {"action": "candidate_skipped", "reason": error or "未提供候选"}
    _atomic_write_json(
        work / CANDIDATE_RECORD_NAME,
        {
            "schema": MEMORY_SCHEMA,
            "phase_run_id": phase_run_id,
            "candidate": candidate,
            "prepared_at": _utc_iso(),
        },
    )
    return {"action": "candidate_ready", "candidate": path.name}


def publish_candidate_after_review(
    work: Path,
    *,
    component: str | None,
    identifier: str,
    vulnerability_id: int,
    phase_run_id: int | None,
    runtime: str | None,
    vuln_type: str | None,
) -> dict[str, Any] | None:
    """仅在 Reviewer 正常通过后发布候选，并以独立条目避免覆盖。"""
    slug = component_slug(component)
    entries = _entries_dir(component)
    if not slug or entries is None:
        return None
    record_path = work / CANDIDATE_RECORD_NAME
    if not record_path.is_file():
        # 本轮未要求写候选（首次短时成功等）——静默跳过，避免误报「缺少 schema」
        return None
    record = _load_json(record_path)
    candidate, error = validate_candidate(
        record.get("candidate") if isinstance(record, dict) else None
    )
    if candidate is None:
        return {"action": "candidate_skipped", "reason": error or "未提供候选"}
    if not isinstance(record, dict) or record.get("phase_run_id") != phase_run_id:
        return {"action": "candidate_skipped", "reason": "候选不属于当前成功的 PoC 阶段"}

    entry_id = uuid.uuid4().hex
    now = _utc_iso()
    entry = {
        **candidate,
        "entry_id": entry_id,
        "component_key": slug,
        "runtime": (runtime or "").strip().lower(),
        "vuln_type": (vuln_type or "").strip().lower(),
        "source": {
            "vulnerability_id": vulnerability_id,
            "identifier": identifier,
            "phase_run_id": phase_run_id,
            "reviewer": "pass",
        },
        "status": "active",
        "published_at": now,
    }
    component_root = component_dir(component)
    assert component_root is not None
    manifest_path = component_root / "manifest.json"
    entry_path = entries / f"{entry_id}.json"
    with _component_lock(component):
        _atomic_write_json(entry_path, entry)
        manifest = _load_json(manifest_path) or {
            "schema": MEMORY_SCHEMA,
            "component_key": slug,
            "entries": [],
        }
        manifest["schema"] = MEMORY_SCHEMA
        manifest["component_key"] = slug
        existing = manifest.get("entries")
        manifest["entries"] = existing if isinstance(existing, list) else []
        manifest["entries"].append(
            {
                "entry_id": entry_id,
                "path": f"entries/{entry_path.name}",
                "published_at": now,
            }
        )
        _atomic_write_json(manifest_path, manifest)
    return {"action": "published", "docs": [entry_path.name], "dir": str(entries)}
