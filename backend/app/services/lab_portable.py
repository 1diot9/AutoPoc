"""靶场可迁移性：静态检查 docker/ 配方，确保异机可一键 rebuild。

标准布局（相对漏洞 docker/）：

  env.json
  Dockerfile          # 或 build/Dockerfile
  docker-compose.yml  # 可选
  start.sh            # 可选，存在则启动优先走它
  build/              # 构建上下文（脚本/配置；不要放本机 jar/war）

流水线在 docker 阶段交卷时强制评估；不通过则不能标 docker_ready。
启动（lab_recreate）仍按 start.sh → compose → Dockerfile 顺序重建。
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .lab_recreate import (
    dockerfile_from_refs,
    find_lab_compose_file,
    find_lab_dockerfile,
    find_lab_start_script,
    is_host_local_image_ref,
)

logger = logging.getLogger(__name__)

_SKIP_EXPORT_EXTS = {".jar", ".war", ".whl", ".zip", ".gz", ".tgz", ".tar"}
_COPY_LINE = re.compile(r"^\s*(COPY|ADD)\s+(.+)$", re.IGNORECASE)
_COMPOSE_AUTOPOC_IMAGE = re.compile(
    r"^\s*image\s*:\s*['\"]?autopoc[-/]",
    re.IGNORECASE | re.MULTILINE,
)
_COMPOSE_BUILD = re.compile(r"^\s*build\s*:", re.MULTILINE)
_START_PULL_LOCAL = re.compile(
    r"\b(?:docker\s+pull|FROM)\s+autopoc[-/]",
    re.IGNORECASE,
)


@dataclass
class PortableReport:
    ok: bool
    recipe: str
    errors: list[str] = field(default_factory=list)


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _copy_sources(rest: str) -> list[str]:
    token = rest.strip()
    if token.startswith("["):
        try:
            arr = json.loads(token)
        except json.JSONDecodeError:
            return []
        if isinstance(arr, list) and len(arr) >= 2:
            return [str(x) for x in arr[:-1]]
        return []
    parts = token.split()
    flags = 0
    while flags < len(parts) and parts[flags].startswith("--"):
        flags += 1
    body = parts[flags:]
    if len(body) < 2:
        return []
    return body[:-1]


def _source_exists(work: Path, dockerfile: Path, src: str) -> bool:
    if not src or src.startswith("-") or "*" in src or "?" in src:
        return True
    if "://" in src:
        return True
    rel = Path(src)
    if rel.is_absolute():
        return rel.exists()
    return (work / rel).exists() or (dockerfile.parent / rel).exists()


def _check_dockerfile(work: Path, dockerfile: Path) -> list[str]:
    errors: list[str] = []
    try:
        rel = dockerfile.relative_to(work)
    except ValueError:
        rel = Path(dockerfile.name)
    text = _read(dockerfile)
    if not text.strip():
        errors.append(f"{rel} 为空")
        return errors

    froms = dockerfile_from_refs(text)
    local_froms = [ref for ref in froms if is_host_local_image_ref(ref)]
    if local_froms:
        shown = ", ".join(local_froms[:4])
        errors.append(
            f"{rel} 的 FROM 指向本机私有镜像（{shown}），"
            "异机无法从 Docker Hub 拉取"
        )

    multi_stage = len(froms) >= 2
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = _COPY_LINE.match(line)
        if not m:
            continue
        rest = m.group(2)
        if "--from=" in rest.lower():
            continue
        for src in _copy_sources(rest):
            ext = Path(src).suffix.lower()
            if ext in _SKIP_EXPORT_EXTS and not multi_stage:
                errors.append(
                    f"{rel} COPY/ADD 了 {src}（知识库导出会跳过 jar/war/zip），"
                    "且无多阶段构建，异机无法重建"
                )
                continue
            if not _source_exists(work, dockerfile, src):
                errors.append(f"{rel} COPY/ADD 的 {src} 不在 docker/ 目录中")
    return errors


def _check_compose(work: Path, compose: Path) -> list[str]:
    text = _read(compose)
    if not text.strip():
        return [f"{compose.relative_to(work)} 为空"]
    if _COMPOSE_AUTOPOC_IMAGE.search(text) and not _COMPOSE_BUILD.search(text):
        try:
            rel = compose.relative_to(work)
        except ValueError:
            rel = Path(compose.name)
        return [
            f"{rel} 使用 image: autopoc-… 且没有 build:，"
            "异机无法 pull 该标签"
        ]
    return []


def _check_start_script(work: Path, script: Path) -> list[str]:
    text = _read(script)
    if _START_PULL_LOCAL.search(text):
        try:
            rel = script.relative_to(work)
        except ValueError:
            rel = Path(script.name)
        return [f"{rel} 仍在 pull/FROM 本机 autopoc 镜像，异机无法使用"]
    return []


def _load_env(work: Path) -> dict:
    path = work / "env.json"
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def assess_lab_portability(work: Path) -> PortableReport:
    """静态评估 docker/ 是否足以在新机器一键启动（不跑 docker build）。"""
    errors: list[str] = []
    if not work.is_dir():
        return PortableReport(ok=False, recipe="none", errors=["缺少 docker/ 目录"])

    env = _load_env(work)
    if not env:
        errors.append("缺少有效 env.json")
    else:
        if not str(env.get("container_name") or "").strip():
            errors.append("env.json 缺少 container_name")
        if not str(env.get("runtime") or "").strip():
            errors.append("env.json 缺少 runtime")

    dockerfile = find_lab_dockerfile(work)
    compose = find_lab_compose_file(work)
    start = find_lab_start_script(work)

    if start is not None:
        recipe = "start.sh"
    elif compose is not None:
        recipe = "compose"
    elif dockerfile is not None:
        recipe = "dockerfile"
    else:
        recipe = "none"
        errors.append("缺少可迁移配方：需要 Dockerfile、compose 或 start.sh")

    if recipe in {"dockerfile", "compose"} and env:
        if env.get("host_port") is None or env.get("container_port") is None:
            if compose is None:
                errors.append("env.json 缺少 host_port / container_port（单容器重建需要）")

    for df in sorted(work.rglob("Dockerfile")):
        if df.is_file() and not df.is_symlink():
            errors.extend(_check_dockerfile(work, df))

    if compose is not None:
        errors.extend(_check_compose(work, compose))
    if start is not None:
        errors.extend(_check_start_script(work, start))

    uniq = _uniq_errors(errors)
    return PortableReport(ok=not uniq, recipe=recipe, errors=uniq)


def _uniq_errors(errors: list[str]) -> list[str]:
    seen: set[str] = set()
    uniq: list[str] = []
    for item in errors:
        if item in seen:
            continue
        seen.add(item)
        uniq.append(item)
    return uniq


def private_base_errors(work: Path) -> list[str]:
    """Dockerfile / compose / start.sh 是否依赖本机 ``autopoc-*`` 标签。"""
    if not work.is_dir():
        return []
    errors: list[str] = []
    for df in sorted(work.rglob("Dockerfile")):
        if not df.is_file() or df.is_symlink():
            continue
        for item in _check_dockerfile(work, df):
            if "本机私有镜像" in item:
                errors.append(item)
    compose = find_lab_compose_file(work)
    if compose is not None:
        errors.extend(_check_compose(work, compose))
    start = find_lab_start_script(work)
    if start is not None:
        errors.extend(_check_start_script(work, start))
    return _uniq_errors(errors)


_FAIL_STATUSES = frozenset({"completed", "docker_ready"})
_SKIP_STATUSES = frozenset(
    {"docker_building", "poc_running", "pending_review", "skipped"}
)
_SKIP_JOB_MODES = frozenset({"closed_source", "benchmark"})
_FAIL_ERROR = "靶场配方不可迁移（FROM 本机 autopoc 镜像），自动模式将重新搭建"


def fail_private_base_labs(db: Any) -> list[dict[str, Any]]:
    """扫描已就绪靶场：FROM autopoc-* 则标 failed，供自动模式重跑 docker。

    不创建磁盘目录；不改进行中 / skipped / 闭源 / 跑分条目。
    """
    from sqlalchemy.orm import joinedload

    from ..models import Vulnerability
    from . import paths

    marked: list[dict[str, Any]] = []
    vulns = (
        db.query(Vulnerability)
        .options(joinedload(Vulnerability.job), joinedload(Vulnerability.docker_env))
        .filter(Vulnerability.status.notin_(tuple(_SKIP_STATUSES)))
        .all()
    )
    for vuln in vulns:
        job = vuln.job
        if job and job.mode in _SKIP_JOB_MODES:
            continue
        jobs_root = Path(paths.JOBS_DIR)
        work = jobs_root / str(vuln.job_id) / "vulns" / str(vuln.id) / "docker"
        errors = private_base_errors(work)
        if not errors:
            continue
        report = assess_lab_portability(work)
        persist_portable_report(work, report)
        write_portability_failure_reason(work, errors)
        prev = str(vuln.status or "")
        if prev in _FAIL_STATUSES:
            vuln.status = "failed"
            vuln.error = _FAIL_ERROR
        elif prev == "failed":
            vuln.error = _FAIL_ERROR
        env = vuln.docker_env
        if env is not None:
            notes = str(env.compose_or_run_notes or "").strip()
            prefix = "靶场配方不可迁移：" + "；".join(errors)
            if prefix not in notes:
                env.compose_or_run_notes = prefix if not notes else f"{prefix}\n{notes}"
        marked.append(
            {
                "vuln_id": int(vuln.id),
                "identifier": str(vuln.identifier or ""),
                "prev_status": prev,
            }
        )
    if marked:
        db.commit()
    return marked


def persist_portable_report(work: Path, report: PortableReport) -> dict:
    """把 portable / portable_errors 写回 env.json，返回合并后的 meta。"""
    env = _load_env(work)
    env["portable"] = bool(report.ok)
    env["portable_recipe"] = report.recipe
    if report.errors:
        env["portable_errors"] = report.errors
        env["accepted"] = False
        prefix = "靶场配方不可迁移：" + "；".join(report.errors)
        old = str(env.get("notes") or "").strip()
        if prefix not in old:
            env["notes"] = prefix if not old else f"{prefix}\n{old}"
    else:
        env.pop("portable_errors", None)
    path = work / "env.json"
    try:
        work.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(env, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
    except OSError as exc:
        logger.warning("写入 env.json portable 字段失败: %s", exc)
    return env


def write_portability_failure_reason(work: Path, errors: list[str]) -> None:
    """覆盖 failure_reason.md，让接续 docker 优先改可迁移配方。"""
    from .paths import failure_reason_path

    path = failure_reason_path(work)
    bullets = "\n".join(f"- {e}" for e in errors)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "\n".join(
            [
                "# docker phase failure reason",
                "",
                "## Summary",
                "靶场在本机可能已跑起来，但配方不可迁移：导入新机器后无法一键启动。",
                "",
                "## Blockers",
                bullets,
                "",
                "## Suggested next steps",
                "- 把 Dockerfile 的 FROM 改成公开镜像（python / eclipse-temurin / vulhub / ghcr 等），禁止 FROM autopoc-*。",
                "- 在 Dockerfile 内 RUN 安装依赖，或提供 start.sh / compose `build:`。",
                "- 不要 COPY 本机 jar/war；知识库导出会丢掉这些文件。",
                "- env.json 的 image 可以是构建后的 autopoc-{slug}:latest 标签。",
                "",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
