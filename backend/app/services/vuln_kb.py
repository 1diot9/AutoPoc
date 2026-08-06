"""Agent 漏洞知识库：查询 completed 漏洞元数据与产物（相对路径，无本机绝对路径）。

网页一键复现：get_poc_meta / run_poc（argparse dest 名）。
MCP：get_poc_meta_mcp / run_poc_mcp / get_poc_result（CLI flag 键，异步 job + 轮询）。
"""

from __future__ import annotations

import threading
import time
import uuid
from copy import deepcopy
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Literal

from sqlalchemy import or_
from sqlalchemy.orm import Session, joinedload

from ..config import settings
from ..models import Artifact, SessionLocal, Vulnerability
from . import nuclei_runner, poc_runner
from .enten_exp import list_exp_files as _list_enten_exp_files

ArtifactKind = Literal["report", "poc", "nuclei", "exp"]

DEFAULT_MAX_CHARS = 30_000
HARD_CHUNK_MAX = 100_000
DEFAULT_SEARCH_LIMIT = 10
MAX_SEARCH_LIMIT = 50
DEFAULT_SEARCH_SEVERITIES = ("critical",)
DEFAULT_POC_OUTPUT_CHARS = 50_000
HARD_POC_OUTPUT_MAX = 200_000
DEFAULT_NUCLEI_OUTPUT_CHARS = 50_000
HARD_NUCLEI_OUTPUT_MAX = 200_000
# 单次 run_nuclei 最多选多少条漏洞（按 vuln 条数，不按展开后的 yaml 模板数）
MAX_NUCLEI_VULNS = 10
# 兼容旧名
MAX_NUCLEI_RULES = MAX_NUCLEI_VULNS
DEFAULT_NUCLEI_TIMEOUT = 300
NUCLEI_JOB_TTL_S = 3600
POC_JOB_TTL_S = 3600
_POC_SCRIPT_PREFERENCE = ("exploit.py", "poc.py", "detect.py", "main.py")

_nuclei_jobs_lock = threading.Lock()
_nuclei_jobs: dict[str, dict[str, Any]] = {}
_poc_jobs_lock = threading.Lock()
_poc_jobs: dict[str, dict[str, Any]] = {}

_POC_SKIP_DIRS = frozenset({"logs", "__pycache__", ".git", "node_modules", "_memory"})
_POC_SKIP_NAMES = frozenset(
    {
        "result.json",
        "env.json",
        "vuln.json",
        "failure_reason.md",
        "memory_update.md",
        "memory_candidate.json",
    }
)
_TEXT_EXTS = frozenset(
    {
        ".py",
        ".md",
        ".txt",
        ".json",
        ".yml",
        ".yaml",
        ".xml",
        ".sql",
        ".sh",
        ".bash",
        ".js",
        ".ts",
        ".go",
        ".java",
        ".jsp",
        ".html",
        ".css",
        ".toml",
        ".ini",
        ".cfg",
        ".conf",
        ".properties",
        ".b64",
        ".payload",
    }
)
_NUCLEI_EXTS = frozenset({".yml", ".yaml"})


class VulnKbError(Exception):
    """可映射为工具错误信息的业务异常。"""

    def __init__(self, message: str, *, code: str = "error") -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass
class ArtifactFileInfo:
    path: str
    size: int


def _is_under(root: Path, candidate: Path) -> bool:
    try:
        candidate.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def _artifact_root(art: Artifact, kind: ArtifactKind) -> Path | None:
    if kind == "report":
        if not art.report_path:
            return None
        p = Path(art.report_path)
        return p if p.is_file() else None
    mapping = {
        "poc": art.poc_path,
        "nuclei": art.nuclei_path,
        "exp": art.exp_path,
    }
    raw = mapping[kind]
    if not raw:
        return None
    p = Path(raw)
    return p if p.exists() else None


def _has_artifact(art: Artifact | None, kind: ArtifactKind) -> bool:
    if not art:
        return False
    root = _artifact_root(art, kind)
    if root is None:
        return False
    if kind == "report":
        return root.is_file()
    return bool(_list_files_on_disk(art, kind))


def _list_files_on_disk(art: Artifact, kind: ArtifactKind) -> list[ArtifactFileInfo]:
    root = _artifact_root(art, kind)
    if root is None:
        return []

    files: list[Path] = []
    if kind == "report":
        files = [root]
    elif kind == "poc":
        if not root.is_dir():
            return []
        for p in sorted(root.rglob("*")):
            if not p.is_file():
                continue
            rel_parts = p.relative_to(root).parts
            if any(part in _POC_SKIP_DIRS for part in rel_parts):
                continue
            if p.name in _POC_SKIP_NAMES or p.name.startswith("."):
                continue
            if p.suffix.lower() in _TEXT_EXTS or p.suffix == "":
                files.append(p)
    elif kind == "nuclei":
        if not root.is_dir():
            return []
        files = sorted(
            p
            for p in root.rglob("*")
            if p.is_file() and not p.name.startswith(".") and p.suffix.lower() in _NUCLEI_EXTS
        )
    elif kind == "exp":
        if not root.is_dir():
            return []
        files = _list_enten_exp_files(root)

    out: list[ArtifactFileInfo] = []
    for p in files:
        if kind == "report":
            rel = "report.md"
        else:
            rel = str(p.relative_to(root)).replace("\\", "/")
        try:
            size = p.stat().st_size
        except OSError:
            continue
        out.append(ArtifactFileInfo(path=rel, size=size))
    return out


def _resolve_file(art: Artifact, kind: ArtifactKind, rel_path: str | None) -> tuple[str, Path]:
    root = _artifact_root(art, kind)
    if root is None:
        raise VulnKbError(f"{kind} artifact missing", code="not_found")

    if kind == "report":
        if rel_path and rel_path not in {"report.md", Path(root).name, "."}:
            raise VulnKbError("report path must be report.md", code="bad_path")
        return "report.md", root

    if not root.is_dir():
        raise VulnKbError(f"{kind} root missing", code="not_found")

    listed = _list_files_on_disk(art, kind)
    if not listed:
        raise VulnKbError(f"no {kind} files", code="not_found")

    if not rel_path:
        if len(listed) == 1:
            rel_path = listed[0].path
        else:
            names = ", ".join(f.path for f in listed[:20])
            raise VulnKbError(
                f"multiple {kind} files; pass path. available: {names}",
                code="need_path",
            )

    rel_norm = rel_path.replace("\\", "/").lstrip("/")
    if ".." in Path(rel_norm).parts:
        raise VulnKbError("path traversal rejected", code="bad_path")

    target = (root / rel_norm).resolve()
    if not _is_under(root, target) or not target.is_file():
        raise VulnKbError(f"file not found: {rel_norm}", code="not_found")

    allowed = {f.path for f in listed}
    if rel_norm not in allowed:
        raise VulnKbError(f"file not in {kind} listing: {rel_norm}", code="not_found")

    return rel_norm, target


def _resolve_file_across_kinds(
    art: Artifact, rel_path: str
) -> tuple[str, ArtifactKind, Path]:
    """按相对 path 在 report/poc/nuclei/exp 中唯一匹配；0 命中 not_found，多命中 ambiguous。"""
    if not rel_path or not str(rel_path).strip():
        raise VulnKbError("path is required", code="bad_request")
    rel_norm = rel_path.replace("\\", "/").lstrip("/")
    if not rel_norm or ".." in Path(rel_norm).parts:
        raise VulnKbError("path traversal rejected", code="bad_path")

    hits: list[tuple[ArtifactKind, str, Path]] = []
    available: list[str] = []
    for kind in ("report", "poc", "nuclei", "exp"):
        listed = _list_files_on_disk(art, kind)  # type: ignore[arg-type]
        for info in listed:
            available.append(f"{kind}:{info.path}")
            if info.path == rel_norm:
                rel, target = _resolve_file(art, kind, info.path)  # type: ignore[arg-type]
                hits.append((kind, rel, target))  # type: ignore[misc]

    if not hits:
        hint = ", ".join(available[:30]) if available else "(none)"
        raise VulnKbError(
            f"file not found: {rel_norm}. available: {hint}",
            code="not_found",
        )
    if len(hits) > 1:
        kinds = ", ".join(sorted({h[0] for h in hits}))
        raise VulnKbError(
            f"path {rel_norm!r} matches multiple kinds ({kinds}); "
            "rename/disambiguate or pick a unique relative path",
            code="ambiguous",
        )
    kind, rel, target = hits[0]
    return rel, kind, target


def _vuln_hit(row: Vulnerability) -> dict[str, Any]:
    """search_vulns 列表条目：不含 summary（详情见 get_vuln）。"""
    return {
        "id": row.id,
        "identifier": row.identifier,
        "title": row.title,
        "component": row.component,
        "vuln_type": row.vuln_type,
        "severity": row.severity,
    }


def _parse_severities(severity: str | None) -> list[str]:
    """解析严重度过滤；空值默认 critical。支持逗号或 + 分隔。"""
    if severity is None or not str(severity).strip():
        return list(DEFAULT_SEARCH_SEVERITIES)
    parts = [p.strip().lower() for p in str(severity).replace("+", ",").split(",")]
    return [p for p in parts if p] or list(DEFAULT_SEARCH_SEVERITIES)


def list_components(
    *,
    q: str | None = None,
    limit: int = 0,
    db: Session | None = None,
) -> dict[str, Any]:
    """列出 completed 知识库中的不重复组件（可模糊过滤）。

    排除 review_forced_pass；limit<=0 表示不截断。
    """
    own_session = db is None
    if own_session:
        db = SessionLocal()
    assert db is not None
    try:
        query = (
            db.query(Vulnerability.component)
            .filter(Vulnerability.status == "completed")
            .filter(Vulnerability.review_forced_pass.is_(False))
            .filter(Vulnerability.component.isnot(None))
            .filter(Vulnerability.component != "")
        )
        if q and q.strip():
            query = query.filter(Vulnerability.component.ilike(f"%{q.strip()}%"))
        rows = query.all()
        counts: dict[str, int] = {}
        canonical: dict[str, str] = {}
        for (raw,) in rows:
            comp = str(raw or "").strip()
            if not comp:
                continue
            key = comp.casefold()
            if key not in canonical:
                canonical[key] = comp
            counts[key] = counts.get(key, 0) + 1

        items = [
            {"component": canonical[k], "count": counts[k]}
            for k in sorted(canonical.keys())
        ]
        total = len(items)
        cap = int(limit or 0)
        if cap > 0:
            items = items[:cap]
        return {
            "count": len(items),
            "total": total,
            "limit": cap if cap > 0 else None,
            "q": (q or "").strip() or None,
            "status_filter": "completed",
            "items": items,
        }
    finally:
        if own_session:
            db.close()


def search_vulns(
    *,
    q: str | None = None,
    component: str | None = None,
    severity: str | None = "critical",
    limit: int = DEFAULT_SEARCH_LIMIT,
    db: Session | None = None,
) -> dict[str, Any]:
    """检索漏洞；固定 status=completed；严重度默认 critical。

    列表项不含 summary（详见 get_vuln）；q 仍可匹配库内 summary。
    """
    own_session = db is None
    if own_session:
        db = SessionLocal()
    assert db is not None
    try:
        limit = max(1, min(int(limit or DEFAULT_SEARCH_LIMIT), MAX_SEARCH_LIMIT))
        severities = _parse_severities(severity)
        query = db.query(Vulnerability)
        query = query.filter(Vulnerability.status == "completed")
        # 知识库检索排除 Reviewer 强制通过（质量未确认）
        query = query.filter(Vulnerability.review_forced_pass.is_(False))
        if component:
            query = query.filter(Vulnerability.component.ilike(f"%{component.strip()}%"))
        if severities:
            query = query.filter(
                or_(*[Vulnerability.severity.ilike(s) for s in severities])
            )
        if q and q.strip():
            term = f"%{q.strip()}%"
            query = query.filter(
                or_(
                    Vulnerability.identifier.ilike(term),
                    Vulnerability.title.ilike(term),
                    Vulnerability.summary.ilike(term),
                    Vulnerability.component.ilike(term),
                )
            )
        total = query.count()
        rows = query.order_by(Vulnerability.id.desc()).limit(limit).all()
        return {
            "count": len(rows),
            "total": total,
            "limit": limit,
            "status_filter": "completed",
            "severity_filter": severities,
            "items": [_vuln_hit(r) for r in rows],
        }
    finally:
        if own_session:
            db.close()


def get_vuln(
    *,
    vuln_id: int,
    db: Session | None = None,
) -> dict[str, Any]:
    """按 id 取详情与相对文件清单。"""
    own_session = db is None
    if own_session:
        db = SessionLocal()
    assert db is not None
    try:
        row = (
            db.query(Vulnerability)
            .options(joinedload(Vulnerability.artifact))
            .filter(Vulnerability.id == int(vuln_id))
            .first()
        )
        if not row:
            raise VulnKbError("vulnerability not found", code="not_found")

        art = row.artifact
        files: dict[str, list[dict[str, Any]]] = {}
        if art:
            for kind in ("report", "poc"):
                files[kind] = [asdict(f) for f in _list_files_on_disk(art, kind)]  # type: ignore[arg-type]

        return {
            "id": row.id,
            "identifier": row.identifier,
            "title": row.title,
            "summary": row.summary,
            "component": row.component,
            "vuln_type": row.vuln_type,
            "severity": row.severity,
            "source_url": row.source_url,
            "affected_versions": row.affected_versions,
            "files": files,
        }
    finally:
        if own_session:
            db.close()


def get_artifact(
    *,
    vuln_id: int,
    path: str,
    offset: int = 0,
    max_chars: int = DEFAULT_MAX_CHARS,
    full: bool = False,
    db: Session | None = None,
) -> dict[str, Any]:
    """按相对 path 读取产物文本（跨 report/poc/nuclei/exp 唯一匹配）；可用 offset 分页。"""
    own_session = db is None
    if own_session:
        db = SessionLocal()
    assert db is not None
    try:
        row = (
            db.query(Vulnerability)
            .options(joinedload(Vulnerability.artifact))
            .filter(Vulnerability.id == int(vuln_id))
            .first()
        )
        if not row or not row.artifact:
            raise VulnKbError("vulnerability or artifact not found", code="not_found")

        rel, kind, file_path = _resolve_file_across_kinds(row.artifact, path)
        try:
            text = file_path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            raise VulnKbError(f"read failed: {exc}", code="io_error") from exc

        total = len(text)
        offset = max(0, int(offset or 0))
        if offset > total:
            offset = total

        if full or max_chars == 0:
            chunk_size = HARD_CHUNK_MAX
        else:
            chunk_size = max(1, min(int(max_chars), HARD_CHUNK_MAX))

        end = min(total, offset + chunk_size)
        content = text[offset:end]
        truncated = end < total
        next_offset = end if truncated else None

        return {
            "vuln_id": row.id,
            "identifier": row.identifier,
            "kind": kind,
            "path": rel,
            "offset": offset,
            "next_offset": next_offset,
            "max_chars": chunk_size,
            "total_chars": total,
            "truncated": truncated,
            "content": content,
        }
    finally:
        if own_session:
            db.close()


def _load_vuln_with_poc(
    *,
    vuln_id: int,
    db: Session,
    need_docker: bool = False,
) -> tuple[Vulnerability, Path]:
    opts = [joinedload(Vulnerability.artifact)]
    if need_docker:
        opts.append(joinedload(Vulnerability.docker_env))
    row = (
        db.query(Vulnerability)
        .options(*opts)
        .filter(Vulnerability.id == int(vuln_id))
        .first()
    )
    if not row or not row.artifact:
        raise VulnKbError("vulnerability or artifact not found", code="not_found")
    root = _artifact_root(row.artifact, "poc")
    if root is None or not root.is_dir():
        raise VulnKbError("poc artifact missing", code="not_found")
    return row, root


def _pick_default_poc_script(scripts: list[str]) -> str | None:
    if not scripts:
        return None
    lower_map = {s.lower(): s for s in scripts}
    for name in _POC_SCRIPT_PREFERENCE:
        if name in lower_map:
            return lower_map[name]
    # 偏好根目录脚本，再退回列表首项
    roots = [s for s in scripts if "/" not in s]
    return roots[0] if roots else scripts[0]


def _clip_output(text: str, max_chars: int) -> tuple[str, bool]:
    if len(text) <= max_chars:
        return text, False
    keep = max(0, max_chars - 32)
    return text[:keep] + "\n…(output truncated)\n", True


def get_poc_meta(
    *,
    vuln_id: int,
    db: Session | None = None,
) -> dict[str, Any]:
    """列出可运行的 Python PoC 及 argparse 参数元数据（相对路径，无绝对路径）。"""
    own_session = db is None
    if own_session:
        db = SessionLocal()
    assert db is not None
    try:
        row, root = _load_vuln_with_poc(vuln_id=vuln_id, db=db, need_docker=True)
        target_url = row.docker_env.target_url if row.docker_env else None
        docker_status = row.docker_env.status if row.docker_env else None
        host_port = row.docker_env.host_port if row.docker_env else None
        suggested = poc_runner.build_suggested_defaults(target_url, host_port)

        scripts: list[dict[str, Any]] = []
        for path in poc_runner.list_python_pocs(root):
            rel = str(path.relative_to(root.resolve())).replace("\\", "/")
            description, args, parse_ok = poc_runner.parse_argparse_script(path)
            scripts.append(
                {
                    "path": rel,
                    "description": description,
                    "parse_ok": parse_ok,
                    "args": [
                        {
                            "name": a["name"],
                            "flags": a.get("flags") or [],
                            "positional": bool(a.get("positional")),
                            "required": bool(a.get("required")),
                            "arg_type": a.get("arg_type") or "str",
                            "default": a.get("default"),
                            "help": a.get("help"),
                            "choices": a.get("choices"),
                        }
                        for a in args
                    ],
                }
            )

        paths = [s["path"] for s in scripts]
        return {
            "vuln_id": row.id,
            "identifier": row.identifier,
            "scripts": scripts,
            "default_script": _pick_default_poc_script(paths),
            "target_url": target_url,
            "docker_status": docker_status,
            "suggested": suggested,
            "note": (
                "仅对已授权目标执行；先按 scripts[].args 填 args，"
                "parse_ok=false 时用 extra_args 传原始 CLI 参数。"
            ),
        }
    finally:
        if own_session:
            db.close()


def run_poc(
    *,
    vuln_id: int,
    script: str | None = None,
    args: dict[str, Any] | None = None,
    extra_args: list[str] | None = None,
    timeout: int | None = None,
    max_output_chars: int = DEFAULT_POC_OUTPUT_CHARS,
    db: Session | None = None,
) -> dict[str, Any]:
    """在本机同步执行指定漏洞的 Python PoC，返回 stdout/stderr/exit_code。

    安全约束：仅允许 poc/ 目录内已登记的 .py；禁止 path traversal；带超时与输出截断。
    """
    own_session = db is None
    if own_session:
        db = SessionLocal()
    assert db is not None
    try:
        row, root = _load_vuln_with_poc(vuln_id=vuln_id, db=db)
        listed = [
            str(p.relative_to(root.resolve())).replace("\\", "/")
            for p in poc_runner.list_python_pocs(root)
        ]
        if not listed:
            raise VulnKbError("no runnable python poc scripts", code="not_found")

        script_rel = (script or "").strip() or None
        if not script_rel:
            script_rel = _pick_default_poc_script(listed)
        if not script_rel:
            raise VulnKbError("no poc script selected", code="bad_request")

        timeout_s = int(timeout) if timeout is not None else int(settings.poc_run_timeout)
        if timeout_s < 1 or timeout_s > 600:
            raise VulnKbError("timeout must be 1–600 seconds", code="bad_request")

        out_limit = int(max_output_chars or DEFAULT_POC_OUTPUT_CHARS)
        if out_limit <= 0:
            out_limit = DEFAULT_POC_OUTPUT_CHARS
        out_limit = min(out_limit, HARD_POC_OUTPUT_MAX)

        raw_extra = [str(a) for a in (extra_args or []) if str(a).strip()]
        if len(raw_extra) > 64:
            raise VulnKbError("extra_args too long (max 64)", code="bad_request")

        try:
            result = poc_runner.run_poc_script(
                root,
                script_rel,
                args=args or {},
                extra_args=raw_extra,
                timeout=timeout_s,
            )
        except ValueError as exc:
            raise VulnKbError(str(exc), code="bad_request") from exc

        stdout, stdout_truncated = _clip_output(result.get("stdout") or "", out_limit)
        # 为 stderr 保留独立额度，避免被 stdout 占满
        stderr, stderr_truncated = _clip_output(result.get("stderr") or "", out_limit)

        return {
            "vuln_id": row.id,
            "identifier": row.identifier,
            "script": result.get("script") or script_rel,
            "command": result.get("command") or [],
            "exit_code": result.get("exit_code"),
            "duration_ms": result.get("duration_ms") or 0,
            "timed_out": bool(result.get("timed_out")),
            "stdout": stdout,
            "stderr": stderr,
            "stdout_truncated": stdout_truncated,
            "stderr_truncated": stderr_truncated,
            "max_output_chars": out_limit,
            "warning": "仅对已授权目标使用；本工具会在本机真实执行 PoC 网络请求。",
        }
    finally:
        if own_session:
            db.close()


def get_poc_meta_mcp(
    *,
    vuln_id: int,
    db: Session | None = None,
) -> dict[str, Any]:
    """MCP 用精简 PoC 元数据：每参数仅 flag / required / arg_type / help。"""
    full = get_poc_meta(vuln_id=vuln_id, db=db)
    scripts: list[dict[str, Any]] = []
    for s in full.get("scripts") or []:
        slim_args: list[dict[str, Any]] = []
        for a in s.get("args") or []:
            flag = poc_runner.prefer_cli_flag(a.get("flags") or [])
            if not flag:
                continue
            slim_args.append(
                {
                    "flag": flag,
                    "required": bool(a.get("required")),
                    "arg_type": a.get("arg_type") or "str",
                    "help": a.get("help"),
                }
            )
        scripts.append(
            {
                "path": s.get("path"),
                "description": s.get("description"),
                "args": slim_args,
            }
        )
    return {
        "vuln_id": full.get("vuln_id"),
        "identifier": full.get("identifier"),
        "scripts": scripts,
    }


def run_poc_mcp(
    *,
    vuln_id: int,
    args: dict[str, Any],
    script: str | None = None,
    timeout: int | None = None,
    max_output_chars: int = DEFAULT_POC_OUTPUT_CHARS,
    db: Session | None = None,
) -> dict[str, Any]:
    """MCP 用：启动后台 PoC 执行，立刻返回 job_id；用 get_poc_result 轮询。"""
    if args is None or not isinstance(args, dict):
        raise VulnKbError("args must be an object of CLI flags", code="bad_request")
    try:
        extra = poc_runner.flag_args_to_argv(args)
    except ValueError as exc:
        raise VulnKbError(str(exc), code="bad_request") from exc

    timeout_s = int(timeout) if timeout is not None else int(settings.poc_run_timeout)
    if timeout_s < 1 or timeout_s > 600:
        raise VulnKbError("timeout must be 1–600 seconds", code="bad_request")

    out_limit = int(max_output_chars or DEFAULT_POC_OUTPUT_CHARS)
    if out_limit <= 0:
        out_limit = DEFAULT_POC_OUTPUT_CHARS
    out_limit = min(out_limit, HARD_POC_OUTPUT_MAX)

    own_session = db is None
    if own_session:
        db = SessionLocal()
    assert db is not None
    try:
        row, root = _load_vuln_with_poc(vuln_id=vuln_id, db=db)
        listed = [
            str(p.relative_to(root.resolve())).replace("\\", "/")
            for p in poc_runner.list_python_pocs(root)
        ]
        if not listed:
            raise VulnKbError("no runnable python poc scripts", code="not_found")
        script_rel = (script or "").strip() or None
        if not script_rel:
            script_rel = _pick_default_poc_script(listed)
        if not script_rel:
            raise VulnKbError("no poc script selected", code="bad_request")
        # 启动前校验脚本路径，避免无效 job
        try:
            poc_runner.resolve_poc_script(root, script_rel)
        except ValueError as exc:
            raise VulnKbError(str(exc), code="bad_request") from exc
        identifier = row.identifier
        poc_root = str(root)
    finally:
        if own_session:
            db.close()

    job_id = uuid.uuid4().hex
    now = time.time()
    job: dict[str, Any] = {
        "job_id": job_id,
        "status": "pending",
        "vuln_id": int(vuln_id),
        "identifier": identifier,
        "command": [],
        "exit_code": None,
        "timed_out": False,
        "stdout": "",
        "stderr": "",
        "max_output_chars": out_limit,
        "error": None,
        "created_at": now,
        "updated_at": now,
        "_poc_root": poc_root,
        "_script": script_rel,
        "_extra": extra,
        "_timeout": timeout_s,
    }
    with _poc_jobs_lock:
        _purge_poc_jobs(now)
        _poc_jobs[job_id] = job

    thread = threading.Thread(
        target=_poc_worker,
        args=(job_id,),
        name=f"poc-job-{job_id[:8]}",
        daemon=True,
    )
    thread.start()

    return {
        "job_id": job_id,
        "message": "已启动后台 PoC；用 get_poc_result(job_id) 轮询结果。",
    }


def _purge_poc_jobs(now: float | None = None) -> None:
    ts = time.time() if now is None else now
    stale = [
        jid
        for jid, job in _poc_jobs.items()
        if ts - float(job.get("updated_at") or job.get("created_at") or 0) > POC_JOB_TTL_S
    ]
    for jid in stale:
        _poc_jobs.pop(jid, None)


def _poc_job_public(job: dict[str, Any]) -> dict[str, Any]:
    return {
        "job_id": job["job_id"],
        "status": job["status"],
        "vuln_id": job.get("vuln_id"),
        "identifier": job.get("identifier"),
        "command": list(job.get("command") or []),
        "exit_code": job.get("exit_code"),
        "timed_out": bool(job.get("timed_out")),
        "stdout": job.get("stdout") or "",
        "stderr": job.get("stderr") or "",
        "max_output_chars": job.get("max_output_chars"),
        "error": job.get("error"),
    }


def _poc_worker(job_id: str) -> None:
    with _poc_jobs_lock:
        job = _poc_jobs.get(job_id)
        if not job:
            return
        job["status"] = "running"
        job["updated_at"] = time.time()
        poc_root = Path(str(job["_poc_root"]))
        script_rel = str(job["_script"])
        extra = list(job["_extra"])
        timeout_s = int(job["_timeout"])
        out_limit = int(job["max_output_chars"])

    try:
        try:
            result = poc_runner.run_poc_script(
                poc_root,
                script_rel,
                args={},
                extra_args=extra,
                timeout=timeout_s,
            )
        except ValueError as exc:
            with _poc_jobs_lock:
                job = _poc_jobs.get(job_id)
                if job:
                    job["status"] = "failed"
                    job["error"] = str(exc)
                    job["updated_at"] = time.time()
            return

        stdout, _ = _clip_output(result.get("stdout") or "", out_limit)
        stderr, _ = _clip_output(result.get("stderr") or "", out_limit)
        with _poc_jobs_lock:
            job = _poc_jobs.get(job_id)
            if not job:
                return
            job["command"] = result.get("command") or []
            job["exit_code"] = result.get("exit_code")
            job["timed_out"] = bool(result.get("timed_out"))
            job["stdout"] = stdout
            job["stderr"] = stderr
            job["status"] = "done"
            job["updated_at"] = time.time()
    except Exception as exc:  # noqa: BLE001 — 后台任务需落盘错误状态
        with _poc_jobs_lock:
            job = _poc_jobs.get(job_id)
            if job:
                job["status"] = "failed"
                job["error"] = str(exc)
                job["updated_at"] = time.time()


def get_poc_result(*, job_id: str) -> dict[str, Any]:
    """查询异步 PoC 任务。status=running|done|failed。"""
    jid = (job_id or "").strip()
    if not jid:
        raise VulnKbError("job_id is required", code="bad_request")
    with _poc_jobs_lock:
        _purge_poc_jobs()
        job = _poc_jobs.get(jid)
        if not job:
            raise VulnKbError("poc job not found or expired", code="not_found")
        return _poc_job_public(job)


def _purge_nuclei_jobs(now: float | None = None) -> None:
    ts = time.time() if now is None else now
    stale = [
        jid
        for jid, job in _nuclei_jobs.items()
        if ts - float(job.get("updated_at") or job.get("created_at") or 0) > NUCLEI_JOB_TTL_S
    ]
    for jid in stale:
        _nuclei_jobs.pop(jid, None)


def _nuclei_job_public(job: dict[str, Any]) -> dict[str, Any]:
    """对外快照：只保留任务进度与每条是否命中等关键信息。"""
    return {
        "job_id": job["job_id"],
        "status": job["status"],
        "target": list(job.get("target") or []),
        "total": int(job.get("total") or 0),
        "completed": int(job.get("completed") or 0),
        "hit_count": int(job.get("hit_count") or 0),
        "results": deepcopy(job.get("results") or []),
        "error": job.get("error"),
    }


def _prepare_nuclei_scan(
    *,
    vuln_ids: list[int],
    target: str,
    extra_flags: str | None,
    timeout: int | None,
    max_output_chars: int,
    db: Session,
) -> dict[str, Any]:
    raw_ids = [int(x) for x in (vuln_ids or [])]
    if not raw_ids:
        raise VulnKbError("vuln_ids is required", code="bad_request")
    seen: set[int] = set()
    ids: list[int] = []
    for vid in raw_ids:
        if vid in seen:
            continue
        seen.add(vid)
        ids.append(vid)
    if len(ids) > MAX_NUCLEI_VULNS:
        raise VulnKbError(
            f"vuln_ids too many (max {MAX_NUCLEI_VULNS}, got {len(ids)})",
            code="bad_request",
        )

    targets = [t.strip() for t in str(target or "").splitlines() if t.strip()]
    if not targets:
        raise VulnKbError("target is required (URL / host, one per line)", code="bad_request")

    timeout_s = int(timeout) if timeout is not None else DEFAULT_NUCLEI_TIMEOUT
    if timeout_s < 1 or timeout_s > 3600:
        raise VulnKbError("timeout must be 1–3600 seconds", code="bad_request")

    out_limit = int(max_output_chars or DEFAULT_NUCLEI_OUTPUT_CHARS)
    if out_limit <= 0:
        out_limit = DEFAULT_NUCLEI_OUTPUT_CHARS
    out_limit = min(out_limit, HARD_NUCLEI_OUTPUT_MAX)

    extra = nuclei_runner.split_extra_flags(extra_flags)
    if len(extra) > 64:
        raise VulnKbError("extra_flags too long (max 64 tokens)", code="bad_request")

    rows = (
        db.query(Vulnerability)
        .options(joinedload(Vulnerability.artifact))
        .filter(Vulnerability.id.in_(ids))
        .all()
    )
    by_id = {r.id: r for r in rows}
    missing = [vid for vid in ids if vid not in by_id]
    if missing:
        raise VulnKbError(
            f"vulnerabilities not found: {missing}",
            code="not_found",
        )

    per_vuln: list[dict[str, Any]] = []
    total_templates = 0
    for vid in ids:
        row = by_id[vid]
        art = row.artifact
        templates = nuclei_runner.list_nuclei_templates(art.nuclei_path if art else None)
        rels: list[str] = []
        if art and art.nuclei_path and templates:
            root = Path(art.nuclei_path)
            for t in templates:
                try:
                    rels.append(str(t.relative_to(root)).replace("\\", "/"))
                except ValueError:
                    rels.append(t.name)
        total_templates += len(templates)
        per_vuln.append(
            {
                "vuln_id": row.id,
                "identifier": row.identifier,
                "title": row.title,
                "templates": [str(p) for p in templates],
                "template_paths": rels,
            }
        )

    if total_templates == 0:
        raise VulnKbError(
            "no nuclei templates among selected vulns",
            code="not_found",
        )

    try:
        nuclei_bin = nuclei_runner.find_nuclei()
    except nuclei_runner.NucleiRunnerError as exc:
        raise VulnKbError(exc.message, code=exc.code) from exc

    with_templates = sum(1 for x in per_vuln if x["templates"])
    per_timeout = max(30, timeout_s // max(1, with_templates))

    return {
        "ids": ids,
        "targets": targets,
        "per_vuln": per_vuln,
        "total_templates": total_templates,
        "extra": extra,
        "out_limit": out_limit,
        "per_timeout": per_timeout,
        "nuclei_bin": nuclei_bin,
    }


def _nuclei_item_summary(
    item: dict[str, Any],
    *,
    hit: bool = False,
    skipped: bool = False,
    reason: str | None = None,
    timed_out: bool = False,
    error: str | None = None,
) -> dict[str, Any]:
    """MCP / 轮询结果条目：只保留漏洞身份与是否命中。"""
    out: dict[str, Any] = {
        "vuln_id": item["vuln_id"],
        "identifier": item["identifier"],
        "title": item["title"],
        "hit": bool(hit),
    }
    if skipped:
        out["skipped"] = True
        if reason:
            out["reason"] = reason
    if timed_out:
        out["timed_out"] = True
    if error:
        out["error"] = error
    return out


def _run_one_nuclei_item(
    *,
    item: dict[str, Any],
    targets: list[str],
    extra: list[str],
    out_limit: int,
    per_timeout: int,
    nuclei_bin: str,
) -> dict[str, Any]:
    del out_limit  # 对外结果不再返回原始 output
    templates = [Path(p) for p in (item.get("templates") or [])]
    if not templates:
        return _nuclei_item_summary(
            item, hit=False, skipped=True, reason="无 nuclei 模板"
        )

    try:
        run = nuclei_runner.run_nuclei_on_templates(
            targets,
            templates,
            extra_flags=extra,
            timeout=per_timeout,
            nuclei_bin=nuclei_bin,
        )
    except nuclei_runner.NucleiRunnerError as exc:
        return _nuclei_item_summary(item, hit=False, error=exc.message)

    hit = bool(run.get("hit"))

    db = SessionLocal()
    try:
        row = (
            db.query(Vulnerability)
            .options(joinedload(Vulnerability.artifact))
            .filter(Vulnerability.id == int(item["vuln_id"]))
            .first()
        )
        if row and row.artifact:
            row.artifact.nuclei_result = "hit" if hit else "miss"
            try:
                db.commit()
            except Exception:
                db.rollback()
    finally:
        db.close()

    return _nuclei_item_summary(
        item,
        hit=hit,
        timed_out=bool(run.get("timed_out")),
        error=run.get("error"),
    )


def _nuclei_worker(job_id: str) -> None:
    with _nuclei_jobs_lock:
        job = _nuclei_jobs.get(job_id)
        if not job:
            return
        job["status"] = "running"
        job["updated_at"] = time.time()
        per_vuln = list(job["_per_vuln"])
        targets = list(job["target"])
        extra = list(job["_extra"])
        out_limit = int(job["max_output_chars"])
        per_timeout = int(job["_per_timeout"])
        nuclei_bin = str(job["_nuclei_bin"])

    try:
        for item in per_vuln:
            result = _run_one_nuclei_item(
                item=item,
                targets=targets,
                extra=extra,
                out_limit=out_limit,
                per_timeout=per_timeout,
                nuclei_bin=nuclei_bin,
            )
            with _nuclei_jobs_lock:
                job = _nuclei_jobs.get(job_id)
                if not job:
                    return
                job["results"].append(result)
                job["completed"] = int(job.get("completed") or 0) + 1
                if result.get("hit"):
                    job["hit_count"] = int(job.get("hit_count") or 0) + 1
                job["updated_at"] = time.time()
        with _nuclei_jobs_lock:
            job = _nuclei_jobs.get(job_id)
            if job:
                job["status"] = "done"
                job["updated_at"] = time.time()
    except Exception as exc:  # noqa: BLE001 — 后台任务需落盘错误状态
        with _nuclei_jobs_lock:
            job = _nuclei_jobs.get(job_id)
            if job:
                job["status"] = "failed"
                job["error"] = str(exc)
                job["updated_at"] = time.time()


def run_nuclei(
    *,
    vuln_ids: list[int],
    target: str,
    extra_flags: str | None = None,
    timeout: int | None = None,
    max_output_chars: int = DEFAULT_NUCLEI_OUTPUT_CHARS,
    db: Session | None = None,
) -> dict[str, Any]:
    """启动异步 nuclei 扫描；立刻返回 job_id。全部完成后经 get_nuclei_result 读取。"""
    own_session = db is None
    if own_session:
        db = SessionLocal()
    assert db is not None
    try:
        prepared = _prepare_nuclei_scan(
            vuln_ids=vuln_ids,
            target=target,
            extra_flags=extra_flags,
            timeout=timeout,
            max_output_chars=max_output_chars,
            db=db,
        )
    finally:
        if own_session:
            db.close()

    job_id = uuid.uuid4().hex
    now = time.time()
    job = {
        "job_id": job_id,
        "status": "pending",
        "target": prepared["targets"],
        "vuln_ids": prepared["ids"],
        "template_count": prepared["total_templates"],
        "total": len(prepared["per_vuln"]),
        "completed": 0,
        "hit_count": 0,
        "results": [],
        "error": None,
        "max_output_chars": prepared["out_limit"],
        "created_at": now,
        "updated_at": now,
        "_per_vuln": prepared["per_vuln"],
        "_extra": prepared["extra"],
        "_per_timeout": prepared["per_timeout"],
        "_nuclei_bin": prepared["nuclei_bin"],
    }
    with _nuclei_jobs_lock:
        _purge_nuclei_jobs(now)
        _nuclei_jobs[job_id] = job

    thread = threading.Thread(
        target=_nuclei_worker,
        args=(job_id,),
        name=f"nuclei-job-{job_id[:8]}",
        daemon=True,
    )
    thread.start()

    return {
        "job_id": job_id,
        "message": "已启动后台扫描；用 get_nuclei_result(job_id) 轮询，完成后看 results[].hit。",
    }


def get_nuclei_result(*, job_id: str) -> dict[str, Any]:
    """查询异步 nuclei 任务。

    未全部完成时仅返回 status=running（无 results），避免轮询重复输出增量结果；
    status=done|failed 时才返回完整 results（漏洞身份与是否命中）。
    """
    jid = str(job_id or "").strip()
    if not jid:
        raise VulnKbError("job_id is required", code="bad_request")
    with _nuclei_jobs_lock:
        _purge_nuclei_jobs()
        job = _nuclei_jobs.get(jid)
        if not job:
            raise VulnKbError("nuclei job not found or expired", code="not_found")
        status = str(job.get("status") or "")
        if status in ("pending", "running"):
            return {
                "job_id": job["job_id"],
                "status": "running",
            }
        return _nuclei_job_public(job)
