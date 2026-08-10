"""AI 宿主工具目录（data/tools/{tool_name}/）与调用计数。

人工工具仍在仓库 ``tools/``；本模块只管理 AI 区 catalog / wrapper / 校验。
"""

from __future__ import annotations

import json
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..config import ROOT_DIR
from . import paths

_LOCK = threading.Lock()
_TOOL_NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{1,62}$")
_WRAPPER_NAME = "run"


def normalize_tool_name(raw: str | None) -> str:
    """规范化为目录名：小写、连字符，仅字母数字与 _-。"""
    text = (raw or "").strip().lower()
    text = re.sub(r"[^a-z0-9_-]+", "-", text)
    text = re.sub(r"-{2,}", "-", text).strip("-_")
    if not text or not _TOOL_NAME_RE.match(text):
        return ""
    if text in ("catalog", "_runner", "bin", "src"):
        return ""
    return text


def _utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _empty_catalog() -> dict[str, Any]:
    return {"version": 1, "tools": {}}


def load_catalog() -> dict[str, Any]:
    path = paths.ai_tools_catalog_path()
    if not path.is_file():
        return _empty_catalog()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return _empty_catalog()
    if not isinstance(data, dict):
        return _empty_catalog()
    tools = data.get("tools")
    if not isinstance(tools, dict):
        data["tools"] = {}
    return data


def save_catalog(data: dict[str, Any]) -> None:
    path = paths.ai_tools_catalog_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(payload, encoding="utf-8")
    tmp.replace(path)


def list_manual_tools() -> list[dict[str, Any]]:
    """只读登记仓库 tools/（不计入 AI catalog invoke）。"""
    out: list[dict[str, Any]] = []
    java = ROOT_DIR / "tools" / "java"
    if java.is_dir():
        jars = sorted(java.glob("JNDIInject-*.jar"))
        out.append(
            {
                "name": "java-jndi",
                "provenance": "manual",
                "summary": "JNDI / LDAP 回连宿主工具（JNDIInject jar）",
                "path": str(java),
                "entry": str(jars[0]) if jars else str(java),
                "tags": ["java", "jndi", "ldap"],
                "invoke_count": None,
            }
        )
    ghsa = ROOT_DIR / "tools" / "discover" / "ghsa_crawl.py"
    if ghsa.is_file():
        out.append(
            {
                "name": "ghsa-crawl",
                "provenance": "manual",
                "summary": "GitHub Advisories 爬虫（NL discover Pass2）",
                "path": str(ghsa.parent),
                "entry": str(ghsa),
                "tags": ["discover", "ghsa"],
                "invoke_count": None,
            }
        )
    return out


def list_ai_tools() -> list[dict[str, Any]]:
    catalog = load_catalog()
    tools = catalog.get("tools") or {}
    out: list[dict[str, Any]] = []
    for name, meta in sorted(tools.items(), key=lambda kv: kv[0]):
        if not isinstance(meta, dict):
            continue
        tool_name = normalize_tool_name(str(meta.get("name") or name))
        if not tool_name:
            continue
        tool_dir = paths.ai_tools_dir() / tool_name
        wrapper = tool_dir / "bin" / _WRAPPER_NAME
        out.append(
            {
                "name": tool_name,
                "provenance": "ai",
                "summary": str(meta.get("summary") or ""),
                "tags": list(meta.get("tags") or [])
                if isinstance(meta.get("tags"), list)
                else [],
                "version": int(meta.get("version") or 1),
                "entry": str(wrapper if wrapper.is_file() else tool_dir),
                "path": str(tool_dir),
                "invoke_count": int(meta.get("invoke_count") or 0),
                "last_invoked_at": meta.get("last_invoked_at"),
                "updated_at": meta.get("updated_at"),
            }
        )
    return out


def list_all_tools() -> list[dict[str, Any]]:
    return [*list_manual_tools(), *list_ai_tools()]


def record_invoke(tool_name: str) -> int:
    """原子 +1；返回新计数。未知 tool 仍写入占位以便发现漏登。"""
    name = normalize_tool_name(tool_name)
    if not name:
        raise ValueError("tool_name 无效")
    with _LOCK:
        catalog = load_catalog()
        tools = catalog.setdefault("tools", {})
        entry = tools.get(name)
        if not isinstance(entry, dict):
            entry = {
                "name": name,
                "summary": "",
                "tags": [],
                "version": 1,
                "provenance": "ai",
                "invoke_count": 0,
            }
            tools[name] = entry
        count = int(entry.get("invoke_count") or 0) + 1
        entry["invoke_count"] = count
        entry["last_invoked_at"] = _utc_iso()
        entry["name"] = name
        save_catalog(catalog)
        return count


def _wrapper_source(tool_name: str, impl_rel: str) -> str:
    return f'''#!/usr/bin/env python3
"""AutoPoc AI tool wrapper — regenerated by pipeline; do not hand-edit."""
from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

TOOL_NAME = {tool_name!r}
TOOL_DIR = Path(__file__).resolve().parents[1]
CATALOG = TOOL_DIR.parent / "catalog.json"
IMPL = TOOL_DIR / {impl_rel!r}


def _record() -> None:
    try:
        data = {{"version": 1, "tools": {{}}}}
        if CATALOG.is_file():
            data = json.loads(CATALOG.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                data = {{"version": 1, "tools": {{}}}}
        tools = data.setdefault("tools", {{}})
        if not isinstance(tools, dict):
            tools = {{}}
            data["tools"] = tools
        entry = tools.get(TOOL_NAME)
        if not isinstance(entry, dict):
            entry = {{"name": TOOL_NAME, "provenance": "ai", "invoke_count": 0}}
            tools[TOOL_NAME] = entry
        entry["name"] = TOOL_NAME
        entry["invoke_count"] = int(entry.get("invoke_count") or 0) + 1
        entry["last_invoked_at"] = datetime.now(timezone.utc).isoformat()
        tmp = CATALOG.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\\n", encoding="utf-8")
        tmp.replace(CATALOG)
    except OSError:
        pass


def main() -> None:
    _record()
    if not IMPL.is_file():
        print(f"missing implementation: {{IMPL}}", file=sys.stderr)
        raise SystemExit(2)
    os.execv(sys.executable, [sys.executable, str(IMPL), *sys.argv[1:]])


if __name__ == "__main__":
    main()
'''


def ensure_wrapper(tool_name: str, *, impl_rel: str | None = None) -> Path:
    """写入/刷新 ``bin/run`` 包装入口（负责计数后转调实现）。"""
    name = normalize_tool_name(tool_name)
    if not name:
        raise ValueError("tool_name 无效")
    tool_dir = paths.ai_tool_dir(name)
    meta_path = tool_dir / "meta.json"
    impl = impl_rel
    if not impl and meta_path.is_file():
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            if isinstance(meta, dict):
                impl = str(meta.get("entry") or meta.get("impl") or "").strip() or None
        except (OSError, json.JSONDecodeError):
            impl = None
    if not impl:
        impl = "src/main.py"
    bin_dir = tool_dir / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    run_path = bin_dir / _WRAPPER_NAME
    run_path.write_text(_wrapper_source(name, impl), encoding="utf-8")
    try:
        run_path.chmod(0o755)
    except OSError:
        pass
    return run_path


def read_tool_meta(tool_name: str) -> dict[str, Any] | None:
    name = normalize_tool_name(tool_name)
    if not name:
        return None
    path = paths.ai_tools_dir() / name / "meta.json"
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def upsert_catalog_from_meta(meta: dict[str, Any], *, vuln_id: int | None = None) -> str:
    """用 meta.json 内容刷新 catalog 条目；返回 tool_name。"""
    name = normalize_tool_name(str(meta.get("name") or ""))
    if not name:
        raise ValueError("meta.name 无效")
    with _LOCK:
        catalog = load_catalog()
        tools = catalog.setdefault("tools", {})
        prev = tools.get(name) if isinstance(tools.get(name), dict) else {}
        vuln_ids = list(prev.get("created_from_vuln_ids") or [])
        if vuln_id is not None and vuln_id not in vuln_ids:
            vuln_ids.append(vuln_id)
        prev_tags = prev.get("tags") if isinstance(prev.get("tags"), list) else []
        meta_tags = meta.get("tags") if isinstance(meta.get("tags"), list) else None
        entry = {
            "name": name,
            "summary": str(meta.get("summary") or prev.get("summary") or ""),
            "tags": list(meta_tags if meta_tags is not None else prev_tags),
            "entry": str(meta.get("entry") or prev.get("entry") or "src/main.py"),
            "version": int(meta.get("version") or prev.get("version") or 1),
            "provenance": "ai",
            "invoke_count": int(prev.get("invoke_count") or 0),
            "last_invoked_at": prev.get("last_invoked_at"),
            "created_from_vuln_ids": vuln_ids,
            "updated_at": _utc_iso(),
        }
        tools[name] = entry
        save_catalog(catalog)
    ensure_wrapper(name, impl_rel=str(entry["entry"]))
    return name


def validate_ai_tool_dir(tool_name: str) -> list[str]:
    """校验 AI 工具目录；返回错误列表（空=通过）。"""
    name = normalize_tool_name(tool_name)
    errors: list[str] = []
    if not name:
        return ["tool_name 无效"]
    tool_dir = paths.ai_tools_dir() / name
    if not tool_dir.is_dir():
        return [f"目录不存在: {tool_dir}"]
    # 禁止逃逸到仓库 tools/
    try:
        tool_dir.resolve().relative_to(paths.ai_tools_dir().resolve())
    except ValueError:
        return ["工具目录必须在 data/tools/ 下"]
    meta = read_tool_meta(name)
    if not meta:
        errors.append("缺少有效 meta.json")
    else:
        if normalize_tool_name(str(meta.get("name") or "")) != name:
            errors.append("meta.name 须与目录名一致")
        entry = str(meta.get("entry") or "").strip()
        if not entry:
            errors.append("meta.entry 为空")
        else:
            impl = tool_dir / entry
            if not impl.is_file():
                errors.append(f"缺少实现文件: {entry}")
    wrapper = tool_dir / "bin" / _WRAPPER_NAME
    if not wrapper.is_file():
        errors.append("缺少 bin/run 包装入口")
    return errors


def format_tools_catalog_for_prompt() -> str:
    """注入 PoC / Tools Builder 的双区工具摘要。"""
    lines: list[str] = [
        "## Host tools catalog",
        "Prefer existing tools over reinventing helpers in `../tmp/`.",
        "Scratch/temp still goes to `../tmp/`; only reusable host utilities belong in tools.",
        "",
        "### Manual tools (repo `tools/` — read-only; do not modify)",
    ]
    manual = list_manual_tools()
    if not manual:
        lines.append("- (none found)")
    for t in manual:
        lines.append(
            f"- `{t['name']}`: {t.get('summary') or ''} — entry `{t.get('entry')}`"
        )
    lines.append("")
    lines.append(
        "### AI tools (`data/tools/{tool_name}/` — call via `bin/run`; do not edit repo `tools/`)"
    )
    ai = list_ai_tools()
    if not ai:
        lines.append("- (none yet)")
    for t in ai:
        tags = ",".join(str(x) for x in (t.get("tags") or [])[:8])
        lines.append(
            f"- `{t['name']}` v{t.get('version') or 1}"
            f" invokes={t.get('invoke_count') or 0}"
            f"{f' tags=[{tags}]' if tags else ''}:"
            f" {t.get('summary') or ''} — run `{t.get('entry')}`"
        )
    lines.append("")
    return "\n".join(lines)


def tmp_has_content(job_id: int, vuln_id: int) -> bool:
    root = paths.tmp_dir(job_id, vuln_id)
    if not root.is_dir():
        return False
    for p in root.rglob("*"):
        if p.is_file() and not p.name.startswith("."):
            return True
    return False


def list_tmp_files(job_id: int, vuln_id: int, *, limit: int = 80) -> list[str]:
    root = paths.tmp_dir(job_id, vuln_id)
    if not root.is_dir():
        return []
    files: list[str] = []
    for p in sorted(root.rglob("*")):
        if not p.is_file() or p.name.startswith("."):
            continue
        try:
            rel = str(p.relative_to(root))
        except ValueError:
            rel = p.name
        files.append(rel)
        if len(files) >= limit:
            break
    return files


def needs_tools_builder(job_id: int, vuln_id: int) -> bool:
    """自动补跑：tmp 有内容且新于上次 decision，或从未跑过。"""
    if not tmp_has_content(job_id, vuln_id):
        return False
    work = paths.tools_builder_dir(job_id, vuln_id)
    decision = work / "decision.json"
    if not decision.is_file():
        return True
    try:
        decision_mtime = decision.stat().st_mtime
    except OSError:
        return True
    tmp_root = paths.tmp_dir(job_id, vuln_id)
    try:
        newest = max(
            (p.stat().st_mtime for p in tmp_root.rglob("*") if p.is_file()),
            default=0.0,
        )
    except OSError:
        return True
    return newest > decision_mtime + 0.5
