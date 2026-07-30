"""Vulnerability aliases helpers (JSON text column)."""

from __future__ import annotations

import json
import re
from typing import Any


def parse_aliases(raw: Any) -> list[str]:
    """Parse aliases from DB text / Codex payload into a clean string list."""
    if raw is None:
        return []
    if isinstance(raw, list):
        items = raw
    elif isinstance(raw, str):
        text = raw.strip()
        if not text:
            return []
        try:
            parsed = json.loads(text)
            items = parsed if isinstance(parsed, list) else [text]
        except json.JSONDecodeError:
            items = [p.strip() for p in re.split(r"[,;\n]", text) if p.strip()]
    else:
        return []
    out: list[str] = []
    seen: set[str] = set()
    for item in items:
        s = str(item).strip()
        if not s:
            continue
        key = s.casefold()
        if key in seen:
            continue
        seen.add(key)
        out.append(s[:256])
        if len(out) >= 32:
            break
    return out


def dumps_aliases(aliases: list[str] | None) -> str | None:
    cleaned = parse_aliases(aliases or [])
    if not cleaned:
        return None
    return json.dumps(cleaned, ensure_ascii=False)
