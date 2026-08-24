"""组件标签规范化：仅保留短产品名（如 n8n、activemq）。"""

from __future__ import annotations

import re

_CJK_RE = re.compile(r"[\u4e00-\u9fff\u3400-\u4dbf\uf900-\ufaff]+")
_COMPONENT_GENERIC = frozenset(
    {
        "php",
        "composer",
        "packagist",
        "java",
        "jvm",
        "node",
        "nodejs",
        "npm",
        "python",
        "pypi",
        "pip",
        "maven",
        "the",
        "and",
        "for",
        "history",
        "historical",
        "vulnerability",
        "vulnerabilities",
        "cve",
        "漏洞",
        "历史",
        "收集",
    }
)


def normalize_component_label(raw: str | None) -> str | None:
    """
    组件标签：仅保留短产品名，去掉用户任务描述与中文说明。
    例：「收集n8n的历史漏洞」→ n8n
    """
    if not raw:
        return None
    s = raw.strip()
    if not s:
        return None

    if re.match(r"^[\w.-]+:[\w.-]+$", s):
        s = s.split(":")[-1].strip()

    if s.startswith("@") and "/" in s:
        scope, name = s[1:].split("/", 1)
        if name.lower() in {"core", "common", "cli", "api"} and scope:
            s = scope
        else:
            s = name or scope

    if len(s) <= 48 and not _CJK_RE.search(s) and len(s.split()) <= 2:
        token = s.split()[0] if s.split() else s
        if token.lower() not in _COMPONENT_GENERIC:
            return token[:256]

    cleaned = _CJK_RE.sub(" ", s)
    cleaned = re.sub(
        r"\b(history|historical|vulnerabilities?|cve|collect|gather|search)\b",
        " ",
        cleaned,
        flags=re.I,
    )
    tokens = [
        t.strip(".,;:!?\"'()[]{}")
        for t in re.split(r"[\s,，、；;]+", cleaned)
        if t and len(t) >= 2
    ]
    candidates = [t for t in tokens if t.lower() not in _COMPONENT_GENERIC]
    if candidates:
        best = min(candidates, key=lambda t: (len(t) > 64, len(t)))
        return best[:256]

    if not _CJK_RE.search(s) and len(s) <= 64:
        return s[:256]
    return None
