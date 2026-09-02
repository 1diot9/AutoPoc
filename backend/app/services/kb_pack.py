"""可提交知识库（kb/）打包与导入。

布局：
  kb/{slug}/
    meta.json
    result.json
    report.md
    poc/ …
    nuclei/ …
    exp/ …
    docker/ … # 开源靶场：Dockerfile / compose / env.json 等
    docs/ …   # 仅闭源
"""

from __future__ import annotations

import io
import json
import logging
import re
import shutil
import tempfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sqlalchemy import func
from sqlalchemy.orm import Session, joinedload

from ..config import ROOT_DIR
from ..models import Artifact, ComponentJob, DockerEnv, Vulnerability
from . import paths
from .aliases import dumps_aliases, parse_aliases
from .enten_exp import detect_app_slug, list_exp_files, pack_relpath
from .pipeline.util import (
    find_poc_result_json,
    lab_container_naming,
    load_json_file,
    poc_is_completed,
)

logger = logging.getLogger(__name__)

SCHEMA_VERSION = 1
KB_DIR = ROOT_DIR / "kb"
# 首次空库启动时自动导入的种子包（与漏洞列表「导出知识库」文件名一致）
SEED_KB_ZIP_NAME = "autopoc-kb-completed.zip"
# zip 根目录清单：记录本次导出勾选了哪些部分（core 始终包含）
KB_MANIFEST_NAME = "manifest.json"

KB_JOB_OPEN = "knowledge-base"
KB_JOB_CLOSED = "knowledge-base-closed"

_POC_SCRIPT_EXTS = frozenset(
    {
        ".py",
        ".sh",
        ".bash",
        ".zsh",
        ".js",
        ".ts",
        ".mjs",
        ".cjs",
        ".rb",
        ".pl",
        ".php",
        ".go",
        ".rs",
        ".java",
        ".kt",
        ".c",
        ".cpp",
        ".cc",
        ".h",
        ".hpp",
        ".cs",
        ".ps1",
        ".lua",
        ".xml",
        ".sql",
        ".jsp",
        ".asp",
        ".aspx",
    }
)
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
_POC_SKIP_DIRS = frozenset({"logs", "__pycache__", ".git", "node_modules", "_memory"})
_DOCKER_SKIP_DIRS = frozenset({"logs", "__pycache__", ".git", "node_modules", "_memory"})
_DOCKER_SKIP_NAMES = frozenset(
    {
        "failure_reason.md",
        "live.log",
        "live.events.jsonl",
        "memory_update.md",
        "memory_candidate.json",
    }
)
# 导出 kb 时不打包本地构建缓存（jar/war/zip 等）；靶场靠 Dockerfile + env.json 异机重建。
_DOCKER_EXPORT_SKIP_EXTS = frozenset(
    {".jar", ".war", ".whl", ".node", ".zip", ".gz", ".tgz", ".tar"}
)
_DOCKER_MAX_EXPORT_BYTES = 5 * 1024 * 1024  # 5 MiB

_SAFE_SLUG = re.compile(r"[^a-z0-9._-]+")


@dataclass(frozen=True)
class KbExportOptions:
    """知识库导出可选部分。core（meta / result / report / poc / nuclei）始终包含。"""

    docker: bool = True
    exp: bool = True
    docs: bool = True

    def as_dict(self) -> dict[str, bool]:
        return {
            "core": True,
            "docker": bool(self.docker),
            "exp": bool(self.exp),
            "docs": bool(self.docs),
        }


def normalize_export_options(
    docker: bool | None = None,
    exp: bool | None = None,
    docs: bool | None = None,
    *,
    default_docker: bool = True,
    default_exp: bool = True,
    default_docs: bool = True,
) -> KbExportOptions:
    return KbExportOptions(
        docker=default_docker if docker is None else bool(docker),
        exp=default_exp if exp is None else bool(exp),
        docs=default_docs if docs is None else bool(docs),
    )


@dataclass
class KbImportStats:
    imported: int = 0
    skipped: int = 0
    failed: int = 0
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "imported": self.imported,
            "skipped": self.skipped,
            "failed": self.failed,
            "warnings": self.warnings,
            "errors": self.errors,
        }


def slug_for_identifier(identifier: str | None, fallback: str = "unknown") -> str:
    raw = (identifier or "").strip().replace("/", "_").replace("\\", "_")
    slug = _SAFE_SLUG.sub("-", raw.casefold()).strip(".-_")
    return slug or fallback


def slug_for_vuln(row: Vulnerability) -> str:
    return slug_for_identifier(row.identifier, fallback=f"vuln-{row.id}")


def repo_kb_dir() -> Path:
    return KB_DIR


def seed_kb_zip_path() -> Path:
    return ROOT_DIR / SEED_KB_ZIP_NAME


def vuln_count(db: Session) -> int:
    return int(db.query(func.count(Vulnerability.id)).scalar() or 0)


def import_seed_kb_zip_if_empty(db: Session) -> KbImportStats | None:
    """仅当库内无任何漏洞时，导入仓库根目录的 autopoc-kb-completed.zip。

    有数据则跳过（返回 None）；zip 不存在也跳过。
    """
    if vuln_count(db) > 0:
        return None
    path = seed_kb_zip_path()
    if not path.is_file():
        stats = KbImportStats()
        stats.warnings.append(f"种子知识库不存在，跳过：{path}")
        return stats
    return import_kb_zip(path.read_bytes(), db, replace=False)


def _is_poc_script(path: Path, root: Path) -> bool:
    if not path.is_file():
        return False
    rel_parts = path.relative_to(root).parts
    if any(part in _POC_SKIP_DIRS for part in rel_parts):
        return False
    if path.name in _POC_SKIP_NAMES or path.name.startswith("."):
        return False
    return path.suffix.lower() in _POC_SCRIPT_EXTS


def _list_poc_scripts(root: Path) -> list[Path]:
    if not root.exists():
        return []
    return sorted(p for p in root.rglob("*") if _is_poc_script(p, root))


def _arcname(prefix: str, *parts: str) -> str:
    bits = [prefix, *[p for p in parts if p]] if prefix else [p for p in parts if p]
    return "/".join(bits)


def _read_runtime(row: Vulnerability) -> str | None:
    docker = paths.docker_dir(row.job_id, row.id)
    env = load_json_file(docker / "env.json") or {}
    runtime = env.get("runtime")
    if isinstance(runtime, str) and runtime.strip():
        return runtime.strip().lower()
    return None


def _runtime_slug(raw: Any) -> str | None:
    if not isinstance(raw, str):
        return None
    token = raw.strip().lower()
    return token[:32] if token else None


def _int_or_none(val: Any) -> int | None:
    if val is None or isinstance(val, bool):
        return None
    try:
        return int(val)
    except (TypeError, ValueError):
        return None


def _float_or_none(val: Any) -> float | None:
    if val is None or isinstance(val, bool):
        return None
    try:
        return float(val)
    except (TypeError, ValueError):
        return None


def _sanitize_lab_env(meta: dict[str, Any]) -> dict[str, Any]:
    """导出用 env.json：去掉本机容器 ID，状态标为 absent，便于异机重建。"""
    out = dict(meta)
    out.pop("container_id", None)
    out["status"] = "absent"
    return out


def _skip_docker_export_file(path: Path) -> bool:
    if path.suffix.lower() in _DOCKER_EXPORT_SKIP_EXTS:
        return True
    try:
        return path.stat().st_size > _DOCKER_MAX_EXPORT_BYTES
    except OSError:
        return True


def _iter_lab_files(docker_root: Path, *, for_export: bool = False) -> list[Path]:
    if not docker_root.is_dir():
        return []
    files: list[Path] = []
    skipped_export = 0
    for p in docker_root.rglob("*"):
        if not p.is_file() or p.is_symlink():
            continue
        try:
            rel = p.relative_to(docker_root)
        except ValueError:
            continue
        if any(part in _DOCKER_SKIP_DIRS for part in rel.parts):
            continue
        if p.name.startswith(".") or p.name in _DOCKER_SKIP_NAMES:
            continue
        if for_export and _skip_docker_export_file(p):
            skipped_export += 1
            continue
        files.append(p)
    if for_export and skipped_export:
        logger.debug(
            "kb export skipped %s large docker artifact(s) under %s",
            skipped_export,
            docker_root,
        )
    return sorted(files)


_COPY_BINARY = re.compile(
    r"^\s*copy\s+[^\n]*\.(jar|war|whl)\b",
    re.IGNORECASE | re.MULTILINE,
)
_FROM_LINE = re.compile(r"^\s*from\s+", re.IGNORECASE | re.MULTILINE)
_FROM_AUTOPOC = re.compile(
    r"^\s*from\s+(?:--\S+\s+)*autopoc[-/]",
    re.IGNORECASE | re.MULTILINE,
)


def _docker_portability_warnings(docker_root: Path, slug: str) -> list[str]:
    """导出前提示：Dockerfile 依赖预编译二进制且不可异机重建。"""
    if not docker_root.is_dir():
        return []
    warnings: list[str] = []
    for df in sorted(docker_root.rglob("Dockerfile")):
        if not df.is_file():
            continue
        try:
            text = df.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if _COPY_BINARY.search(text) and len(_FROM_LINE.findall(text)) < 2:
            rel = df.relative_to(docker_root)
            warnings.append(
                f"{slug}: {rel} 使用 COPY 预编译 jar/war 且无多阶段构建，"
                "异机导入后可能无法一键启动（请改 Dockerfile 或提供 start.sh）"
            )
        if _FROM_AUTOPOC.search(text):
            rel = df.relative_to(docker_root)
            warnings.append(
                f"{slug}: {rel} 的 FROM 指向本机私有 autopoc 镜像，"
                "异机无法从 Docker Hub 拉取（请改成公开基础镜像并在 Dockerfile 内构建）"
            )
    return warnings


def _copy_lab_files(src: Path, dst: Path) -> int:
    """拷贝 docker/ 靶场文件；跳过日志、Memory 链接与失败原因。"""
    if not src.is_dir():
        return 0
    count = 0
    dst.mkdir(parents=True, exist_ok=True)
    for p in _iter_lab_files(src):
        rel = p.relative_to(src)
        target = dst / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(p, target)
        count += 1
    env_path = dst / "env.json"
    if env_path.is_file():
        meta = load_json_file(env_path)
        if isinstance(meta, dict):
            env_path.write_text(
                json.dumps(_sanitize_lab_env(meta), ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
    return count


def _upsert_docker_env_from_lab(db: Session, vuln: Vulnerability, docker_root: Path) -> None:
    """按导入的 docker/ 写入 DockerEnv，使详情页可直接启动靶场。"""
    env_meta = load_json_file(docker_root / "env.json") or {}
    limits = load_json_file(docker_root / "limits.json") or {}
    has_files = any(_iter_lab_files(docker_root))
    if not env_meta and not has_files:
        return

    docker_env = vuln.docker_env
    if docker_env is None:
        docker_env = DockerEnv(vulnerability_id=vuln.id)
        db.add(docker_env)

    naming = lab_container_naming(vuln.identifier, vuln.id)
    docker_env.image = str(env_meta.get("image") or "").strip() or None
    docker_env.container_id = None
    docker_env.container_name = (
        str(env_meta.get("container_name") or "").strip() or naming.get("app") or None
    )
    docker_env.host_port = _int_or_none(env_meta.get("host_port"))
    docker_env.container_port = _int_or_none(env_meta.get("container_port"))
    docker_env.jdwp_host_port = _int_or_none(env_meta.get("jdwp_host_port"))
    docker_env.jdwp_container_port = _int_or_none(env_meta.get("jdwp_container_port"))
    docker_env.inspect_host_port = _int_or_none(env_meta.get("inspect_host_port"))
    docker_env.inspect_container_port = _int_or_none(env_meta.get("inspect_container_port"))
    docker_env.debugpy_host_port = _int_or_none(env_meta.get("debugpy_host_port"))
    docker_env.debugpy_container_port = _int_or_none(env_meta.get("debugpy_container_port"))
    docker_env.runtime = _runtime_slug(env_meta.get("runtime"))
    docker_env.target_url = str(env_meta.get("target_url") or "").strip() or None
    docker_env.memory_limit = (
        str(env_meta.get("memory") or limits.get("memory") or "").strip() or None
    )
    docker_env.cpu_limit = _float_or_none(env_meta.get("cpus") if "cpus" in env_meta else limits.get("cpus"))
    notes = env_meta.get("notes")
    docker_env.compose_or_run_notes = str(notes) if notes is not None else None
    docker_env.status = "absent"
    db.flush()


def build_meta(row: Vulnerability) -> dict[str, Any]:
    job = row.job
    mode = (job.mode if job else None) or "natural_language"
    meta: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "mode": mode,
        "identifier": row.identifier,
        "title": row.title,
        "summary": row.summary,
        "component": row.component,
        "vuln_type": row.vuln_type,
        "severity": row.severity,
        "aliases": parse_aliases(row.aliases),
        "source_url": row.source_url,
        "affected_versions": row.affected_versions,
    }
    runtime = _read_runtime(row)
    if runtime:
        meta["runtime"] = runtime
    if mode == "closed_source":
        target = None
        if job and job.target_url:
            target = job.target_url
        elif row.docker_env and row.docker_env.target_url:
            target = row.docker_env.target_url
        if target:
            meta["target_url"] = target
    return meta


def _result_payload(row: Vulnerability) -> dict[str, Any]:
    art = row.artifact
    payload: dict[str, Any] = {
        "reproduction_result": (art.reproduction_result if art else None) or "unknown",
        "nuclei_result": art.nuclei_result if art else None,
    }
    if art and art.notes:
        payload["notes"] = art.notes
    # 优先磁盘 result.json 中的字段
    if art and art.poc_path:
        disk = find_poc_result_json(Path(art.poc_path))
        if disk:
            meta = load_json_file(disk) or {}
            for key in ("reproduction_result", "nuclei_result", "notes", "nuclei_output"):
                if key in meta and meta[key] is not None:
                    payload[key] = meta[key]
    return payload


def collect_kb_entry_files(
    row: Vulnerability,
    *,
    prefix: str = "",
    parts: KbExportOptions | None = None,
) -> tuple[list[tuple[str, Path]], list[str], dict[str, bytes]]:
    """
    收集单条 KB 文件清单。
    返回 (磁盘文件列表, warnings, 需内联写入的虚拟文件 {arcname: bytes})。
    """
    opts = parts or KbExportOptions()
    warnings: list[str] = []
    virtual: dict[str, bytes] = {}
    files: list[tuple[str, Path]] = []
    seen: set[str] = set()
    slug = slug_for_vuln(row)
    base = _arcname(prefix, slug) if prefix else slug

    def add_file(arc: str, path: Path) -> None:
        if arc in seen or not path.is_file():
            return
        seen.add(arc)
        files.append((arc, path))

    def add_virtual(arc: str, data: bytes) -> None:
        if arc in seen:
            return
        seen.add(arc)
        virtual[arc] = data

    meta = build_meta(row)
    meta["export_parts"] = opts.as_dict()
    add_virtual(
        _arcname(base, "meta.json"),
        json.dumps(meta, ensure_ascii=False, indent=2).encode("utf-8") + b"\n",
    )
    result = _result_payload(row)
    add_virtual(
        _arcname(base, "result.json"),
        json.dumps(result, ensure_ascii=False, indent=2).encode("utf-8") + b"\n",
    )

    art = row.artifact
    if not art:
        warnings.append(f"{slug}: 无 artifact 记录")

    if art and art.report_path:
        report = Path(art.report_path)
        if report.is_file():
            add_file(_arcname(base, "report.md"), report)
        else:
            warnings.append(f"{slug}: 缺少 report.md")

    if art and art.poc_path:
        poc_root = Path(art.poc_path)
        if poc_root.exists():
            for p in _list_poc_scripts(poc_root):
                add_file(_arcname(base, "poc", str(p.relative_to(poc_root))), p)
            for name in ("README.md", "readme.md", "README.txt"):
                readme = poc_root / name
                if readme.is_file():
                    add_file(_arcname(base, "poc", name), readme)

    if art and art.nuclei_path:
        nuclei_root = Path(art.nuclei_path)
        if nuclei_root.exists():
            for p in sorted(nuclei_root.glob("*.y*ml")):
                if p.is_file() and not p.name.startswith("."):
                    add_file(_arcname(base, "nuclei", p.name), p)

    if opts.exp and art and art.exp_path:
        exp_root = Path(art.exp_path)
        if exp_root.exists():
            app = detect_app_slug(exp_root, component=row.component, fallback=slug)
            for p in list_exp_files(exp_root):
                rel = pack_relpath(p, exp_root, app)
                # pack_relpath 可能已含组件名；统一落在 exp/ 下
                rel_parts = Path(rel).parts
                if rel_parts and rel_parts[0] == "exp":
                    add_file(_arcname(base, *rel_parts), p)
                else:
                    add_file(_arcname(base, "exp", *rel_parts), p)

    job = row.job
    closed = bool(job and job.mode == "closed_source")
    if closed:
        if opts.docs:
            docs = paths.docs_dir(job.id)
            doc_count = 0
            if docs.is_dir():
                for p in sorted(docs.rglob("*")):
                    if not p.is_file() or p.name.startswith("."):
                        continue
                    rel = p.relative_to(docs)
                    add_file(_arcname(base, "docs", *rel.parts), p)
                    doc_count += 1
            if doc_count == 0:
                warnings.append(f"{slug}: 闭源条目缺少 docs/")
    elif opts.docker:
        docker_root = paths.docker_dir(row.job_id, row.id)
        lab_count = 0
        skipped_export = 0
        if docker_root.is_dir():
            for p in docker_root.rglob("*"):
                if not p.is_file() or p.is_symlink():
                    continue
                try:
                    rel = p.relative_to(docker_root)
                except ValueError:
                    continue
                if any(part in _DOCKER_SKIP_DIRS for part in rel.parts):
                    continue
                if p.name.startswith(".") or p.name in _DOCKER_SKIP_NAMES:
                    continue
                if _skip_docker_export_file(p):
                    skipped_export += 1
                    continue
                if rel.parts == ("env.json",):
                    env_meta = load_json_file(p)
                    if isinstance(env_meta, dict):
                        add_virtual(
                            _arcname(base, "docker", "env.json"),
                            json.dumps(
                                _sanitize_lab_env(env_meta), ensure_ascii=False, indent=2
                            ).encode("utf-8")
                            + b"\n",
                        )
                        lab_count += 1
                    continue
                add_file(_arcname(base, "docker", *rel.parts), p)
                lab_count += 1
        if skipped_export:
            warnings.append(
                f"{slug}: 导出已跳过 {skipped_export} 个大型 docker 构建产物"
                "（>5MiB 或 jar/war/zip 等；靶场请用 Dockerfile 重建）"
            )
        warnings.extend(_docker_portability_warnings(docker_root, slug))
        if lab_count == 0:
            warnings.append(f"{slug}: 缺少 docker 靶场产物（Dockerfile / compose / env.json）")

    return files, warnings, virtual


def _manifest_payload(opts: KbExportOptions) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "parts": opts.as_dict(),
    }


def _write_kb_zip(
    zf: zipfile.ZipFile,
    rows: list[Vulnerability],
    *,
    root_prefix: str,
    parts: KbExportOptions | None = None,
) -> list[str]:
    opts = parts or KbExportOptions()
    all_warnings: list[str] = []
    manifest_arc = _arcname(root_prefix, KB_MANIFEST_NAME) if root_prefix else KB_MANIFEST_NAME
    zf.writestr(
        manifest_arc,
        json.dumps(_manifest_payload(opts), ensure_ascii=False, indent=2) + "\n",
    )
    for row in rows:
        files, warnings, virtual = collect_kb_entry_files(row, prefix=root_prefix, parts=opts)
        all_warnings.extend(warnings)
        for arc, path in files:
            zf.write(path, arc)
        for arc, data in virtual.items():
            zf.writestr(arc, data)
    return all_warnings


def zip_kb_entries_to_path(
    rows: list[Vulnerability],
    dest: Path,
    *,
    root_prefix: str = "kb",
    parts: KbExportOptions | None = None,
) -> list[str]:
    """将多条漏洞打成 kb/{slug}/… zip 写入 dest（流式落盘，避免整包进内存）。"""
    dest.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as zf:
        warnings = _write_kb_zip(zf, rows, root_prefix=root_prefix, parts=parts)
    if dest.stat().st_size == 0:
        return warnings
    return warnings


def zip_kb_entries(
    rows: list[Vulnerability],
    *,
    root_prefix: str = "kb",
    parts: KbExportOptions | None = None,
) -> tuple[bytes, list[str]]:
    """将多条漏洞打成 kb/{slug}/… zip。返回 (bytes, warnings)。"""
    with tempfile.NamedTemporaryFile(suffix=".zip", prefix="autopoc-kb-", delete=False) as tmp:
        tmp_path = Path(tmp.name)
    try:
        warnings = zip_kb_entries_to_path(rows, tmp_path, root_prefix=root_prefix, parts=parts)
        if not tmp_path.is_file() or tmp_path.stat().st_size == 0:
            return b"", warnings
        return tmp_path.read_bytes(), warnings
    finally:
        tmp_path.unlink(missing_ok=True)


def validate_kb_entry(entry_dir: Path) -> tuple[list[str], list[str]]:
    """校验 KB 条目目录。返回 (errors, warnings)。"""
    errors: list[str] = []
    warnings: list[str] = []
    meta_path = entry_dir / "meta.json"
    meta = load_json_file(meta_path)
    if not meta:
        errors.append("缺少有效 meta.json")
        return errors, warnings
    if not str(meta.get("identifier") or "").strip():
        errors.append("meta.identifier 为空")
    mode = str(meta.get("mode") or "natural_language")

    report = entry_dir / "report.md"
    poc = entry_dir / "poc"
    nuclei = entry_dir / "nuclei"
    exp = entry_dir / "exp"
    result_meta = load_json_file(entry_dir / "result.json")

    if not poc_is_completed(poc, report, nuclei, exp, result_meta):
        errors.append("未满足 completed 产物条件（report/poc/nuclei + success/hit）")

    export_parts = meta.get("export_parts") if isinstance(meta.get("export_parts"), dict) else {}
    if mode == "closed_source":
        docs = entry_dir / "docs"
        if not docs.is_dir() or not any(docs.rglob("*")):
            if export_parts.get("docs") is False:
                warnings.append("导出时未包含 docs/，导入后不会恢复闭源文档")
            else:
                warnings.append("闭源条目缺少 docs/")
    elif export_parts.get("docker") is False:
        docker = entry_dir / "docker"
        has_lab = docker.is_dir() and any(_iter_lab_files(docker))
        if not has_lab:
            warnings.append("导出时未包含 docker 靶场，导入后无法一键启动靶场")

    return errors, warnings


def _find_existing_by_identifier(db: Session, identifier: str) -> Vulnerability | None:
    key = identifier.strip().casefold()
    if not key:
        return None
    rows = (
        db.query(Vulnerability)
        .options(joinedload(Vulnerability.artifact), joinedload(Vulnerability.job))
        .all()
    )
    for row in rows:
        if (row.identifier or "").strip().casefold() == key:
            return row
    return None


def _get_or_create_kb_job(db: Session, *, closed: bool, target_url: str | None = None) -> ComponentJob:
    component = KB_JOB_CLOSED if closed else KB_JOB_OPEN
    mode = "closed_source" if closed else "natural_language"
    job = (
        db.query(ComponentJob)
        .filter(ComponentJob.component == component, ComponentJob.mode == mode)
        .order_by(ComponentJob.id.asc())
        .first()
    )
    if job:
        if closed and target_url and not job.target_url:
            job.target_url = target_url
        return job
    job = ComponentJob(
        component=component,
        mode=mode,
        input_text="Imported from kb/ knowledge base",
        target_url=target_url if closed else None,
        status="completed",
        auto_mode=False,
    )
    db.add(job)
    db.flush()
    return job


def _copy_tree_files(src: Path, dst: Path) -> int:
    """拷贝 src 下所有普通文件到 dst，返回文件数。"""
    if not src.exists():
        return 0
    count = 0
    dst.mkdir(parents=True, exist_ok=True)
    for p in src.rglob("*"):
        if not p.is_file() or p.name.startswith("."):
            continue
        rel = p.relative_to(src)
        target = dst / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(p, target)
        count += 1
    return count


def _merge_docs(src_docs: Path, job_id: int, slug: str) -> int:
    """把条目 docs/ 合并进 job docs_dir；重名时加 slug 前缀。"""
    if not src_docs.is_dir():
        return 0
    dest = paths.docs_dir(job_id)
    dest.mkdir(parents=True, exist_ok=True)
    count = 0
    for p in sorted(src_docs.rglob("*")):
        if not p.is_file() or p.name.startswith("."):
            continue
        name = p.name
        target = dest / name
        if target.exists():
            target = dest / f"{slug}__{name}"
        shutil.copy2(p, target)
        count += 1
    return count


def import_kb_entry(
    entry_dir: Path,
    db: Session,
    *,
    replace: bool = False,
) -> tuple[str, str | None]:
    """
    导入单条 KB 目录。
    返回 (action, detail)：action 为 imported|skipped|failed。
    """
    errors, warnings = validate_kb_entry(entry_dir)
    meta = load_json_file(entry_dir / "meta.json") or {}
    identifier = str(meta.get("identifier") or "").strip()
    slug = slug_for_identifier(identifier, fallback=entry_dir.name)

    if errors and not meta:
        return "failed", f"{slug}: " + "; ".join(errors)

    if not identifier:
        return "failed", f"{slug}: identifier 为空"

    existing = _find_existing_by_identifier(db, identifier)
    if existing and existing.status == "completed" and not replace:
        return "skipped", f"{identifier}: 已存在 completed，跳过"

    if errors:
        return "failed", f"{identifier}: " + "; ".join(errors)

    mode = str(meta.get("mode") or "natural_language").strip()
    closed = mode == "closed_source"
    target_url = str(meta.get("target_url") or "").strip() or None
    job = _get_or_create_kb_job(db, closed=closed, target_url=target_url)

    if existing:
        vuln = existing
        vuln.job_id = job.id
    else:
        vuln = Vulnerability(job_id=job.id, identifier=identifier, title="")
        db.add(vuln)
        db.flush()

    vuln.title = str(meta.get("title") or identifier)[:512]
    vuln.summary = meta.get("summary")
    vuln.component = meta.get("component")
    vuln.vuln_type = meta.get("vuln_type")
    vuln.severity = meta.get("severity")
    vuln.source_url = meta.get("source_url")
    vuln.affected_versions = meta.get("affected_versions")
    vuln.aliases = dumps_aliases(parse_aliases(meta.get("aliases")))
    vuln.status = "completed"
    vuln.error = None
    db.flush()

    work = paths.poc_dir(job.id, vuln.id)
    report = paths.report_path(job.id, vuln.id)
    nuclei = paths.nuclei_dir(job.id, vuln.id)
    exp = paths.exp_dir(job.id, vuln.id)

    refresh_files = replace or existing is not None
    for d in (work, nuclei):
        if d.exists() and refresh_files:
            shutil.rmtree(d, ignore_errors=True)
        d.mkdir(parents=True, exist_ok=True)

    src_report = entry_dir / "report.md"
    if src_report.is_file():
        shutil.copy2(src_report, report)

    _copy_tree_files(entry_dir / "poc", work)
    _copy_tree_files(entry_dir / "nuclei", nuclei)

    src_exp = entry_dir / "exp"
    has_exp = bool(list_exp_files(src_exp))
    if has_exp:
        if exp.exists() and refresh_files:
            shutil.rmtree(exp, ignore_errors=True)
        exp.mkdir(parents=True, exist_ok=True)
        _copy_tree_files(src_exp, exp)
    else:
        exp.mkdir(parents=True, exist_ok=True)

    src_docker = entry_dir / "docker"
    has_docker = src_docker.is_dir() and any(_iter_lab_files(src_docker))
    dst_docker = paths.docker_dir(job.id, vuln.id)
    if has_docker:
        if refresh_files and dst_docker.exists():
            shutil.rmtree(dst_docker, ignore_errors=True)
            dst_docker.mkdir(parents=True, exist_ok=True)
        _copy_lab_files(src_docker, dst_docker)
        _upsert_docker_env_from_lab(db, vuln, dst_docker)

    src_result = entry_dir / "result.json"
    if src_result.is_file():
        shutil.copy2(src_result, work / "result.json")

    if closed:
        src_docs = entry_dir / "docs"
        if src_docs.is_dir() and any(p.is_file() and not p.name.startswith(".") for p in src_docs.rglob("*")):
            _merge_docs(src_docs, job.id, slug)

    result_meta = load_json_file(work / "result.json") or load_json_file(entry_dir / "result.json") or {}

    artifact = vuln.artifact
    if artifact is None:
        artifact = Artifact(vulnerability_id=vuln.id)
        db.add(artifact)
    artifact.report_path = str(report) if report.is_file() else None
    artifact.poc_path = str(work)
    artifact.nuclei_path = str(nuclei) if nuclei.exists() else None
    if has_exp or list_exp_files(exp):
        artifact.exp_path = str(exp)
    elif artifact.exp_path is None:
        artifact.exp_path = str(exp) if exp.exists() else None
    artifact.reproduction_result = str(result_meta.get("reproduction_result") or "success")
    artifact.nuclei_result = result_meta.get("nuclei_result") or "hit"
    if result_meta.get("notes") is not None:
        artifact.notes = result_meta.get("notes")
    if result_meta.get("nuclei_output") is not None:
        artifact.nuclei_output = result_meta.get("nuclei_output")

    db.flush()
    warn_msg = "; ".join(warnings) if warnings else None
    return "imported", warn_msg


def _iter_kb_entry_dirs(root: Path) -> list[Path]:
    """从解压根或仓库 kb/ 找出条目目录（含 meta.json）。"""
    if not root.exists():
        return []
    # 若 root 自身是条目
    if (root / "meta.json").is_file():
        return [root]
    entries: list[Path] = []
    # 支持 root/kb/{slug}/ 或 root/{slug}/
    candidates = [root / "kb", root]
    seen: set[Path] = set()
    for base in candidates:
        if not base.is_dir():
            continue
        for child in sorted(base.iterdir()):
            if not child.is_dir() or child.name.startswith("."):
                continue
            if child.name.lower() == "readme.md":
                continue
            if (child / "meta.json").is_file():
                resolved = child.resolve()
                if resolved not in seen:
                    seen.add(resolved)
                    entries.append(child)
    return entries


def import_kb_tree(
    root: Path,
    db: Session,
    *,
    replace: bool = False,
) -> KbImportStats:
    stats = KbImportStats()
    entries = _iter_kb_entry_dirs(root)
    if not entries:
        stats.warnings.append(f"未找到含 meta.json 的 KB 条目：{root}")
        return stats
    for entry in entries:
        try:
            action, detail = import_kb_entry(entry, db, replace=replace)
            if action == "imported":
                stats.imported += 1
                if detail:
                    stats.warnings.append(detail)
            elif action == "skipped":
                stats.skipped += 1
                if detail:
                    stats.warnings.append(detail)
            else:
                stats.failed += 1
                if detail:
                    stats.errors.append(detail)
        except Exception as exc:  # noqa: BLE001
            stats.failed += 1
            stats.errors.append(f"{entry.name}: {exc}")
            logger.exception("import kb entry failed: %s", entry)
    db.commit()
    return stats


def import_kb_zip(data: bytes, db: Session, *, replace: bool = False) -> KbImportStats:
    with tempfile.TemporaryDirectory(prefix="autopoc_kb_import_") as tmp_str:
        tmp = Path(tmp_str)
        buf = io.BytesIO(data)
        try:
            with zipfile.ZipFile(buf, "r") as zf:
                for info in zf.infolist():
                    name = info.filename
                    if name.startswith("/") or ".." in name:
                        continue
                    zf.extract(info, tmp)
        except zipfile.BadZipFile as exc:
            stats = KbImportStats(failed=1)
            stats.errors.append(f"无效 zip：{exc}")
            return stats
        return import_kb_tree(tmp, db, replace=replace)


def sync_repo_kb(db: Session, *, replace: bool = False) -> KbImportStats:
    """扫描仓库根 kb/ 并补缺导入。"""
    kb = repo_kb_dir()
    if not kb.is_dir():
        stats = KbImportStats()
        stats.warnings.append(f"仓库 kb/ 不存在：{kb}")
        return stats
    return import_kb_tree(kb, db, replace=replace)


def load_completed_vulns_for_export(
    db: Session, *, include_forced: bool = False
) -> list[Vulnerability]:
    """导出知识库默认排除 Reviewer 强制通过条目。"""
    q = (
        db.query(Vulnerability)
        .options(
            joinedload(Vulnerability.artifact),
            joinedload(Vulnerability.job),
            joinedload(Vulnerability.docker_env),
        )
        .filter(Vulnerability.status == "completed")
        .join(Vulnerability.job)
        .filter(ComponentJob.mode != "benchmark")
    )
    if not include_forced:
        q = q.filter(Vulnerability.review_forced_pass.is_(False))
    return q.order_by(Vulnerability.id.asc()).all()


def identifier_exists_casefold(db: Session, identifier: str) -> bool:
    key = identifier.strip().casefold()
    if not key:
        return False
    # SQLite：用 lower 近似；仍以 Python 再确认
    count = (
        db.query(func.count(Vulnerability.id))
        .filter(func.lower(Vulnerability.identifier) == key)
        .scalar()
    )
    return bool(count)
