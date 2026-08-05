"""跨漏洞 PoC 复现记忆：按组件分子目录，以 Markdown 文档存储。

布局::
    data/memory/poc/{component_slug}/*.md

写入条件：本漏洞 poc 曾失败（或接续/重试），最终复现成功时才沉淀。
读取：poc 开跑时只向提示词注入该组件下文档名与目录路径，由 Agent 按需 Read。
"""

from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from ..models import PhaseRun
from . import paths

DEFAULT_DOC_NAME = "reproduce.md"
MEMORY_LINK_NAME = "_memory"


def _utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def component_slug(component: str | None) -> str:
    raw = (component or "").strip().lower()
    if not raw:
        return "unknown"
    slug = re.sub(r"[^a-z0-9]+", "-", raw).strip("-")
    return (slug[:64] or "unknown")


def component_dir(component: str | None) -> Path:
    path = paths.poc_memory_dir() / component_slug(component)
    path.mkdir(parents=True, exist_ok=True)
    return path


def list_docs(component: str | None) -> list[str]:
    """返回组件记忆目录下的 .md 文件名（排序）。"""
    d = component_dir(component)
    names = sorted(
        p.name for p in d.iterdir() if p.is_file() and p.suffix.lower() == ".md"
    )
    return names


def link_component_memory(work: Path, component: str | None) -> Path | None:
    """在 poc 工作目录建立 `_memory` → 组件记忆目录的符号链接，便于 Agent 相对路径读取。"""
    target = component_dir(component)
    link = work / MEMORY_LINK_NAME
    try:
        if link.is_symlink() or link.exists():
            if link.is_symlink():
                try:
                    if link.resolve() == target.resolve():
                        return link
                except OSError:
                    pass
                try:
                    link.unlink()
                except OSError:
                    pass
            else:
                return None
        os.symlink(str(target.resolve()), link, target_is_directory=True)
        return link
    except OSError:
        (work / "memory_dir_path.txt").write_text(
            str(target.resolve()), encoding="utf-8"
        )
        return None


def format_memory_catalog_context(
    component: str | None,
    *,
    work: Path | None = None,
) -> str:
    """注入提示词：仅文档名 + 目录路径，不内联正文。"""
    names = list_docs(component)
    abs_dir = component_dir(component).resolve()
    rel = MEMORY_LINK_NAME
    lines = [
        "\n\n## PoC memory catalog (cross-vuln, same component)",
        f"Component memory directory: `{abs_dir}`",
        f"Working-dir symlink (prefer): `{rel}/` → that directory"
        + (" (linked)" if work and (work / MEMORY_LINK_NAME).exists() else ""),
        "Do **not** assume memory content is inlined below — **Read** a file only when relevant.",
        "",
    ]
    if not names:
        lines.append(
            "No prior memory documents for this component yet "
            f"(directory exists at `{abs_dir}`)."
        )
        lines.append("")
        return "\n".join(lines)

    lines.append("Available memory documents (filenames only):")
    for name in names:
        lines.append(f"- `{rel}/{name}`  (also `{abs_dir / name}`)")
    lines.append("")
    lines.append(
        "When useful, open the most relevant doc first (often `reproduce.md`) "
        "and adapt reproduction tips to this vuln’s versions / lab — do not copy blindly."
    )
    lines.append("")
    return "\n".join(lines)


def format_memory_write_instruction(component: str | None) -> str:
    """仅在「曾失败/接续、即将/已经走成功收尾」时追加到 conclude / 主提示。"""
    names = list_docs(component)
    abs_dir = component_dir(component).resolve()
    rel = MEMORY_LINK_NAME
    lines = [
        "\n\n## PoC memory write (only after recovery from failure)",
        "This vuln’s poc work previously failed (or required resume/retry) and is now "
        "(or about to be) successful.",
        "Persist reusable **reproduction tips** for **future** PoCs of the same component:",
        "",
        "Content must cover:",
        "1. **复现要点** — critical path that made reproduction succeed "
        "(entry, gadget/payload shape, auth/state, trigger order, hit signals).",
        "2. **复现注意点** — pitfalls that wasted time "
        "(wrong version assumptions, debug attach, classpath/deps, false positives).",
        "",
        f"Write under `{rel}/` (symlink) or `{abs_dir}`.",
        "**Prefer updating** an existing document if one fits; otherwise create a new `.md`.",
    ]
    if names:
        lines.append("Existing documents to prefer updating:")
        for name in names:
            lines.append(f"- `{rel}/{name}`")
        if DEFAULT_DOC_NAME in names:
            lines.append(f"Default preference: update `{rel}/{DEFAULT_DOC_NAME}`.")
    else:
        lines.append(
            f"No documents yet — create `{rel}/{DEFAULT_DOC_NAME}` "
            "(or a clear topic name like `fastjson-autotype.md`)."
        )
    lines.extend(
        [
            "",
            "Keep the doc concise Chinese markdown. Include a short header with component "
            f"and last updated time. Do **not** write memory on a first-try clean success "
            "with no prior failure — pipeline only enables this section when recovery applies.",
            "",
        ]
    )
    return "\n".join(lines)


def had_prior_poc_failure(
    work: Path,
    *,
    vuln_id: int,
    db: Session | None = None,
) -> bool:
    """本漏洞 poc 是否曾失败（失败原因文档或历史 failed PhaseRun）。"""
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
            PhaseRun.status.in_(("failed", "cancelled", "interrupted")),
        )
        .count()
    )
    return n > 0


def _safe_doc_name(name: str | None) -> str:
    raw = (name or DEFAULT_DOC_NAME).strip()
    raw = raw.replace("\\", "/").split("/")[-1]
    if not raw.lower().endswith(".md"):
        raw = f"{raw}.md" if raw else DEFAULT_DOC_NAME
    slug = re.sub(r"[^a-zA-Z0-9._-]+", "-", raw).strip(".-")
    if not slug.lower().endswith(".md"):
        slug = f"{slug}.md" if slug else DEFAULT_DOC_NAME
    return slug[:80] or DEFAULT_DOC_NAME


def pick_update_target(component: str | None, preferred: str | None = None) -> Path:
    """优先更新已有文档，否则新建 reproduce.md。"""
    d = component_dir(component)
    names = list_docs(component)
    if preferred:
        cand = _safe_doc_name(preferred)
        if cand in names:
            return d / cand
    if DEFAULT_DOC_NAME in names:
        return d / DEFAULT_DOC_NAME
    if names:
        return d / names[0]
    return d / DEFAULT_DOC_NAME


def write_or_update_doc(
    component: str | None,
    body: str,
    *,
    preferred_name: str | None = None,
    title: str | None = None,
) -> Path:
    """写入或覆盖更新一篇记忆文档；返回路径。"""
    target = pick_update_target(component, preferred_name)
    text = (body or "").strip()
    if not text:
        raise ValueError("empty memory body")
    if not text.startswith("#"):
        heading = title or component_slug(component)
        text = f"# {heading} poc memory\n\n_Updated: {_utc_iso()}_\n\n{text}\n"
    elif "_Updated:" not in text[:400]:
        parts = text.split("\n", 1)
        rest = parts[1] if len(parts) > 1 else ""
        text = f"{parts[0]}\n\n_Updated: {_utc_iso()}_\n{rest}"
        if not text.endswith("\n"):
            text += "\n"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
    return target


def finalize_after_success(
    work: Path,
    *,
    component: str | None,
    identifier: str | None,
    runtime: str | None,
    phase_started_at: datetime | None = None,
) -> dict[str, Any] | None:
    """
    成功且满足「曾失败」时由 pipeline 调用（调用方负责门禁）。

    1. 若 Agent 已在组件目录更新/新建了 .md（mtime ≥ 本阶段开始），记日志即可。
    2. 否则若工作目录有 `memory_update.md`，合并进优先文档。
    3. 再否则用 failure_reason + result.json 薄切片兜底写入/更新 reproduce.md。
    """
    docs_before_mtime = phase_started_at
    if docs_before_mtime is None:
        docs_before_mtime = datetime.min.replace(tzinfo=timezone.utc)
    elif docs_before_mtime.tzinfo is None:
        docs_before_mtime = docs_before_mtime.replace(tzinfo=timezone.utc)
    d = component_dir(component)
    touched: list[str] = []
    for p in d.glob("*.md"):
        try:
            mtime = datetime.fromtimestamp(p.stat().st_mtime, tz=timezone.utc)
        except OSError:
            continue
        if mtime >= docs_before_mtime:
            touched.append(p.name)

    if touched:
        return {
            "action": "agent_wrote",
            "docs": sorted(touched),
            "dir": str(d),
        }

    update_path = work / "memory_update.md"
    if update_path.is_file() and update_path.stat().st_size > 0:
        body = update_path.read_text(encoding="utf-8", errors="replace")
        path = write_or_update_doc(component, body)
        return {
            "action": "merged_memory_update",
            "docs": [path.name],
            "dir": str(d),
        }

    body = _fallback_body_from_work(
        work, component=component, identifier=identifier, runtime=runtime
    )
    if not body:
        return None
    path = write_or_update_doc(component, body, preferred_name=DEFAULT_DOC_NAME)
    return {
        "action": "fallback",
        "docs": [path.name],
        "dir": str(d),
    }


def _fallback_body_from_work(
    work: Path,
    *,
    component: str | None,
    identifier: str | None,
    runtime: str | None,
) -> str:
    fr = paths.failure_reason_path(work)
    fr_text = ""
    if fr.is_file() and fr.stat().st_size > 0:
        fr_text = fr.read_text(encoding="utf-8", errors="replace").strip()

    result_notes = ""
    for cand in (work / "result.json", work.parent / "result.json"):
        if not cand.is_file():
            continue
        try:
            meta = json.loads(cand.read_text(encoding="utf-8"))
            if isinstance(meta, dict):
                bits = []
                if meta.get("reproduction_result"):
                    bits.append(f"reproduction_result: `{meta.get('reproduction_result')}`")
                if meta.get("nuclei_result"):
                    bits.append(f"nuclei_result: `{meta.get('nuclei_result')}`")
                if meta.get("notes"):
                    bits.append(str(meta.get("notes")))
                result_notes = "\n".join(bits)
            break
        except (OSError, json.JSONDecodeError, TypeError):
            result_notes = ""

    if not fr_text and not result_notes:
        return ""

    lines = [
        f"# {component_slug(component)} poc memory",
        "",
        f"_Updated: {_utc_iso()}_",
        "",
        f"- identifier: `{identifier or '?'}`",
        f"- runtime: `{runtime or '?'}`",
        "",
        "## 复现要点",
        "",
        "（由 pipeline 从成功收尾信息自动摘要；请后续人工或 Agent 精炼）",
        "",
    ]
    if result_notes:
        lines.append(result_notes)
        lines.append("")
    lines.extend(["## 复现注意点", ""])
    if fr_text:
        lines.append(fr_text[:3000])
        lines.append("")
    else:
        lines.append("- （无 failure_reason，仅记录成功 result 要点）")
        lines.append("")
    return "\n".join(lines)
