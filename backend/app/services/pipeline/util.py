from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ...models import Vulnerability
from ..codex_runner import CodexResult, extract_json_objects
from ..crawler_service import SEVERITY_ORDER


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


_CVE_RE = re.compile(r"^CVE-(\d{4})-(\d+)$", re.IGNORECASE)


def cve_freshness_key(identifier: str) -> tuple[int, int, int, str]:
    """
    CVE 越新越靠前：先比年份，再比序号（均为降序）。
    非 CVE 排在同严重度 CVE 之后，再按 identifier 降序。
    """
    m = _CVE_RE.match((identifier or "").strip())
    if m:
        return (0, -int(m.group(1)), -int(m.group(2)), identifier.upper())
    return (1, 0, 0, (identifier or "").upper())


def vuln_auto_sort_key(vuln: Vulnerability) -> tuple:
    """自动模式排队：严重度优先，其次 CVE 新鲜度。"""
    sev = SEVERITY_ORDER.get((vuln.severity or "low").lower(), 9)
    return (sev, cve_freshness_key(vuln.identifier))


_POC_SETUP_NAMES = frozenset({"vuln.json", "env.json", "result.json", "logs", "__pycache__"})


def is_poc_noise(path: Path) -> bool:
    """pipeline / codex 内部文件，不算 PoC 制品（含 .codex_last_message_*）。"""
    name = path.name
    if name in _POC_SETUP_NAMES:
        return True
    if name.startswith("."):
        return True
    if name.startswith("__") and name.endswith("__"):
        return True
    return False


def load_json_file(path: Path) -> dict[str, Any] | None:
    if not path.exists() or path.stat().st_size <= 0:
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return None
    return data if isinstance(data, dict) else None


def first_json_from_result(result: CodexResult, *required_keys: str) -> dict[str, Any]:
    """优先读 -o last_message / agent 正文，再扫 JSONL stdout。"""
    for text in (result.parse_text, result.stdout):
        if not text:
            continue
        for obj in extract_json_objects(text):
            if not required_keys or any(k in obj for k in required_keys):
                return obj
    return {}


def format_resume_instruction(instruction: str | None) -> str:
    """接续时追加用户自然语言方向；留空则返回空串（直接接续）。"""
    text = (instruction or "").strip()
    if not text:
        return ""
    return (
        "\n\n## User direction (priority)\n"
        "The operator provided the following natural-language direction for this resume. "
        "Follow it preferentially while still completing the Goals above.\n\n"
        f"{text}\n"
    )


def poc_has_real_outputs(work: Path, report: Path, nuclei: Path) -> bool:
    """判断是否产出了真正的 POC 制品（排除预置文件与 .codex_* 等内部噪声）。"""
    if report.exists() and report.stat().st_size > 0:
        return True
    if any(nuclei.glob("*.y*ml")):
        return True
    result_file = work / "result.json"
    if result_file.exists() and result_file.stat().st_size > 0:
        return True
    if not work.exists():
        return False
    for p in work.iterdir():
        if is_poc_noise(p):
            continue
        if p.is_file() and p.stat().st_size > 0:
            return True
        if p.is_dir() and any(
            x.is_file() and not is_poc_noise(x)
            for x in p.rglob("*")
            if not any(part.startswith(".") for part in x.relative_to(p).parts)
        ):
            return True
    return False
