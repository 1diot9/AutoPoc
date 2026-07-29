"""Enten exp 目录约定：exp/{组件名}/xxx.go + xxx.yml（兼容旧平铺布局）。"""

from __future__ import annotations

import re
from pathlib import Path

from ..component_label import normalize_component_label

_EXP_EXTS = frozenset({".go", ".yml", ".yaml"})
_APP_YML_RE = re.compile(r"(?m)^\s*app:\s*[\"']?([A-Za-z_][\w.-]*)")
_APP_GO_RE = re.compile(r"""AppName\s*=\s*["']([^"']+)["']""")
_PKG_GO_RE = re.compile(r"(?m)^package\s+([A-Za-z_]\w*)")
_SAFE_APP_RE = re.compile(r"[^A-Za-z0-9_.-]+")


def is_exp_file(path: Path) -> bool:
    return path.is_file() and not path.name.startswith(".") and path.suffix.lower() in _EXP_EXTS


def list_exp_files(root: Path) -> list[Path]:
    """列出 exp 下的 .go/.yml（支持平铺或一层 {app}/ 子目录）。"""
    if not root.exists() or not root.is_dir():
        return []
    files: list[Path] = []
    for p in sorted(root.iterdir()):
        if is_exp_file(p):
            files.append(p)
        elif p.is_dir() and not p.name.startswith("."):
            for child in sorted(p.iterdir()):
                if is_exp_file(child):
                    files.append(child)
    return files


def has_enten_pair(exp: Path) -> bool:
    """是否存在至少一对同名的 .go + .yml（同目录；app.go 可不配对）。"""
    if not exp.exists() or not exp.is_dir():
        return False

    dirs: list[Path] = [exp]
    dirs.extend(
        sorted(p for p in exp.iterdir() if p.is_dir() and not p.name.startswith("."))
    )

    for d in dirs:
        go_stems = {
            p.stem
            for p in d.iterdir()
            if is_exp_file(p) and p.suffix.lower() == ".go" and p.name != "app.go" and p.stat().st_size > 0
        }
        yml_stems = {
            p.stem
            for p in d.iterdir()
            if is_exp_file(p) and p.suffix.lower() in {".yml", ".yaml"} and p.stat().st_size > 0
        }
        if go_stems & yml_stems:
            return True
    return False


def sanitize_app_slug(raw: str | None, fallback: str = "app") -> str:
    """路径安全的组件/App 目录名。"""
    norm = normalize_component_label(raw) or (raw or "").strip()
    slug = _SAFE_APP_RE.sub("_", norm).strip("._-")
    if not slug:
        slug = _SAFE_APP_RE.sub("_", (fallback or "app").strip()).strip("._-")
    return (slug or "app")[:64]


def detect_app_slug(exp_root: Path, component: str | None = None, fallback: str = "app") -> str:
    """
    解析 Enten 打包用的 {组件名} 目录：
    1. 已有一层子目录则取其名
    2. 从 yml info.app / Go AppName / package 推断
    3. 回退 vulnerability.component
    """
    if not exp_root.exists():
        return sanitize_app_slug(component, fallback)

    subdirs = [
        p.name
        for p in sorted(exp_root.iterdir())
        if p.is_dir() and not p.name.startswith(".") and any(is_exp_file(c) for c in p.iterdir())
    ]
    if len(subdirs) == 1:
        return sanitize_app_slug(subdirs[0], fallback)
    if len(subdirs) > 1 and component:
        preferred = sanitize_app_slug(component, fallback)
        if preferred in subdirs:
            return preferred

    for p in list_exp_files(exp_root):
        try:
            text = p.read_text(encoding="utf-8", errors="replace")[:4000]
        except OSError:
            continue
        if p.suffix.lower() in {".yml", ".yaml"}:
            m = _APP_YML_RE.search(text)
            if m:
                return sanitize_app_slug(m.group(1), fallback)
        elif p.suffix.lower() == ".go":
            m = _APP_GO_RE.search(text) or _PKG_GO_RE.search(text)
            if m:
                return sanitize_app_slug(m.group(1), fallback)

    return sanitize_app_slug(component, fallback)


def pack_relpath(path: Path, exp_root: Path, app: str) -> str:
    """
    Enten 打包相对路径：{组件名}/xxx.go（可直接落到 modules/exps/）。
    磁盘已是 {app}/file 时保留；平铺文件则包进 app 目录。
    """
    app = sanitize_app_slug(app)
    try:
        rel = path.relative_to(exp_root)
    except ValueError:
        return f"{app}/{path.name}"
    parts = rel.parts
    if len(parts) >= 2:
        return "/".join(parts)
    return f"{app}/{path.name}"
