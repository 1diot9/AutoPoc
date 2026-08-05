"""自定义单文件产出模版：校验、存取、存在性检测。"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field, field_validator

from . import paths

_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_EXT_RE = re.compile(r"^[a-z0-9]{1,16}$")

# 与漏洞目录核心布局冲突的名字
RESERVED_NAMES = frozenset(
    {
        "exp",
        "poc",
        "nuclei",
        "docker",
        "report",
        "docs",
        "logs",
        "live",
        "custom",
        "enten",
        "_memory",
    }
)


class FormatDoc(BaseModel):
    title: str = Field(..., min_length=1, max_length=200)
    body: str = Field(..., min_length=1, max_length=200_000)


class CustomArtifactTemplate(BaseModel):
    name: str
    version: int = 1
    ext: str
    prompt: str = Field(..., min_length=1, max_length=100_000)
    format_docs: list[FormatDoc] = Field(default_factory=list)

    @field_validator("name")
    @classmethod
    def _check_name(cls, v: str) -> str:
        name = (v or "").strip().lower()
        if not _NAME_RE.match(name):
            raise ValueError("name 仅允许小写字母/数字/下划线/连字符，且不能为空")
        if name in RESERVED_NAMES:
            raise ValueError(f"name「{name}」为保留名，请换一个")
        return name

    @field_validator("ext")
    @classmethod
    def _check_ext(cls, v: str) -> str:
        ext = (v or "").strip().lower().lstrip(".")
        if not _EXT_RE.match(ext):
            raise ValueError("ext 须为无点号的短扩展名，如 md / py / json")
        if "/" in ext or "\\" in ext or ".." in ext:
            raise ValueError("ext 不能包含路径字符")
        return ext


def validate_template_dict(raw: dict[str, Any]) -> CustomArtifactTemplate:
    return CustomArtifactTemplate.model_validate(raw)


def parse_template_json(text: str) -> CustomArtifactTemplate:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"JSON 解析失败：{exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("模版须为 JSON 对象")
    return validate_template_dict(data)


def list_templates() -> list[CustomArtifactTemplate]:
    out: list[CustomArtifactTemplate] = []
    root = paths.custom_artifacts_dir()
    for p in sorted(root.glob("*.json")):
        try:
            tpl = parse_template_json(p.read_text(encoding="utf-8"))
            if tpl.name != p.stem:
                # 文件名须与 name 一致；不一致则跳过（或按 name 纠正）
                continue
            out.append(tpl)
        except (OSError, ValueError):
            continue
    return out


def get_template(name: str) -> CustomArtifactTemplate | None:
    name = (name or "").strip().lower()
    path = paths.custom_artifact_path(name)
    if not path.is_file():
        return None
    try:
        tpl = parse_template_json(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if tpl.name != name:
        return None
    return tpl


def save_template(tpl: CustomArtifactTemplate) -> Path:
    path = paths.custom_artifact_path(tpl.name)
    path.write_text(
        json.dumps(tpl.model_dump(), ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return path


def delete_template(name: str) -> bool:
    path = paths.custom_artifact_path((name or "").strip().lower())
    if not path.is_file():
        return False
    path.unlink()
    return True


def custom_single_file_present(vuln_root: Path, name: str, ext: str) -> bool:
    """漏洞根下是否存在非空 `{name}/{name}.{ext}`。"""
    name = (name or "").strip().lower()
    ext = (ext or "").strip().lower().lstrip(".")
    if not name or not ext:
        return False
    d = vuln_root / name
    if not d.is_dir():
        return False
    f = d / f"{name}.{ext}"
    return f.is_file() and f.stat().st_size > 0


def custom_single_file_present_for_vuln(
    job_id: int, vuln_id: int, name: str, ext: str
) -> bool:
    return custom_single_file_present(paths.vuln_dir(job_id, vuln_id), name, ext)


def format_docs_block(tpl: CustomArtifactTemplate) -> str:
    if not tpl.format_docs:
        return ""
    parts = ["\n\n## Format documents\n"]
    for doc in tpl.format_docs:
        parts.append(f"\n### {doc.title}\n\n{doc.body}\n")
    return "".join(parts)
