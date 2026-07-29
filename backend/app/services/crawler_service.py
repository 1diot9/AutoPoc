from __future__ import annotations

import json
import re
from typing import Any, Callable

import httpx

from ..component_label import normalize_component_label
from ..vuln_types import resolve_vuln_type_and_severity
from .live_log import live_log

MAVEN_SEARCH = "https://search.maven.org/solrsearch/select"
OSV_QUERY = "https://api.osv.dev/v1/query"
GHSA_SEARCH = "https://api.github.com/search/code"

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def _pick_identifier(vuln: dict[str, Any]) -> str:
    aliases = vuln.get("aliases") or []
    for a in aliases:
        if isinstance(a, str) and a.upper().startswith("CVE-"):
            return a.upper()
    for a in aliases:
        if isinstance(a, str) and a.upper().startswith("GHSA-"):
            return a.upper()
    return str(aliases[0] if aliases else vuln.get("id") or "UNKNOWN")


def _merge_key(identifier: str) -> str:
    """爬虫结果合并键：优先 CVE，否则原 identifier（大写）。"""
    text = (identifier or "").strip()
    m = re.search(r"CVE-\d{4}-\d+", text, re.I)
    if m:
        return m.group(0).upper()
    return text.upper() or "UNKNOWN"


def search_maven_packages(keyword: str, limit: int = 8) -> list[tuple[str, str]]:
    q = keyword.strip()
    if ":" in q:
        g, a = q.split(":", 1)
        return [(g.strip(), a.strip())]
    params = {"q": f"a:{q} OR g:{q}", "rows": str(limit), "wt": "json"}
    with httpx.Client(timeout=30.0) as client:
        r = client.get(MAVEN_SEARCH, params=params)
        r.raise_for_status()
        docs = r.json().get("response", {}).get("docs") or []
    out: list[tuple[str, str]] = []
    seen: set[str] = set()
    for doc in docs:
        g, a = doc.get("g"), doc.get("a")
        if not g or not a:
            continue
        key = f"{g}:{a}"
        if key in seen:
            continue
        seen.add(key)
        out.append((g, a))
    return out


def query_osv_maven(group: str, artifact: str) -> list[dict[str, Any]]:
    payload = {"package": {"name": f"{group}:{artifact}", "ecosystem": "Maven"}}
    with httpx.Client(timeout=45.0) as client:
        r = client.post(OSV_QUERY, json=payload)
        r.raise_for_status()
        return r.json().get("vulns") or []


def search_ghsa_by_keyword(keyword: str, limit: int = 15) -> list[dict[str, Any]]:
    """Best-effort GHSA lookup via GitHub code search (rate-limited without token)."""
    token = None
    headers: dict[str, str] = {"Accept": "application/vnd.github+json"}
    import os

    if os.environ.get("GITHUB_TOKEN"):
        headers["Authorization"] = f"Bearer {os.environ['GITHUB_TOKEN']}"
    q = f"{keyword} repo:github/advisory-database path:GHSA"
    params = {"q": q, "per_page": str(min(limit, 30))}
    try:
        with httpx.Client(timeout=30.0, headers=headers) as client:
            r = client.get(GHSA_SEARCH, params=params)
            if r.status_code != 200:
                return []
            items = r.json().get("items") or []
    except httpx.HTTPError:
        return []

    found: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in items:
        path = item.get("path") or ""
        m = re.search(r"(GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})", path, re.I)
        if not m:
            continue
        ghsa = m.group(1).upper()
        if ghsa in seen:
            continue
        seen.add(ghsa)
        title = item.get("name") or ghsa
        draft = {
            "identifier": ghsa,
            "title": title,
            "summary": "Matched via GHSA advisory-database search.",
            "component": normalize_component_label(keyword.strip()) or keyword.strip()[:256] or None,
            "source_url": item.get("html_url"),
            "affected_versions": None,
        }
        vtype, severity = resolve_vuln_type_and_severity(draft)
        draft["vuln_type"] = vtype
        draft["severity"] = severity
        found.append(draft)
    return found


def osv_to_vuln_record(vuln: dict[str, Any], package: str) -> dict[str, Any]:
    summary = vuln.get("summary") or vuln.get("details") or ""
    details = vuln.get("details") or ""
    text = summary if summary else details
    if len(text) > 500:
        text = text[:497] + "..."
    affected = None
    for affected_block in vuln.get("affected") or []:
        for r in affected_block.get("ranges") or []:
            events = r.get("events") or []
            parts = []
            for ev in events:
                if "introduced" in ev:
                    parts.append(f">={ev['introduced']}")
                if "fixed" in ev:
                    parts.append(f"<{ev['fixed']}")
            if parts:
                affected = ", ".join(parts)
                break
    refs = vuln.get("references") or []
    source_url = refs[0].get("url") if refs else f"https://osv.dev/vulnerability/{vuln.get('id')}"
    component = normalize_component_label(package.split(":")[-1] if package else None)
    draft = {
        "identifier": _pick_identifier(vuln),
        "title": (summary.split("\n")[0] if summary else _pick_identifier(vuln))[:500],
        "summary": text,
        "component": component,
        "source_url": source_url,
        "affected_versions": affected or package,
    }
    vtype, severity = resolve_vuln_type_and_severity(draft)
    draft["vuln_type"] = vtype
    draft["severity"] = severity
    return draft


def crawl_vulnerabilities(
    job_id: int,
    keyword: str,
    on_progress: Callable[[str], None] | None = None,
) -> list[dict[str, Any]]:
    def prog(msg: str) -> None:
        live_log.append(job_id, msg, source="crawler")
        if on_progress:
            on_progress(msg)

    prog(f"开始爬虫任务，关键词: {keyword}")
    prog("正在 Maven Central 检索组件坐标…")
    packages = search_maven_packages(keyword)
    if not packages:
        prog("Maven 未命中，仅使用关键词检索 GHSA…")
    else:
        prog(f"Maven 命中 {len(packages)} 个坐标: {', '.join(f'{g}:{a}' for g, a in packages[:5])}")

    merged: dict[str, dict[str, Any]] = {}

    for i, (g, a) in enumerate(packages, start=1):
        coord = f"{g}:{a}"
        prog(f"OSV 查询 ({i}/{len(packages)}): {coord}")
        try:
            vulns = query_osv_maven(g, a)
        except httpx.HTTPError as exc:
            prog(f"OSV 查询失败 {coord}: {exc}")
            continue
        prog(f"  → 发现 {len(vulns)} 条")
        for v in vulns:
            rec = osv_to_vuln_record(v, coord)
            merged[_merge_key(rec["identifier"])] = rec

    prog("检索 GHSA 公开索引（补充）…")
    for rec in search_ghsa_by_keyword(keyword):
        merged.setdefault(_merge_key(rec["identifier"]), rec)

    results = list(merged.values())
    results.sort(key=lambda x: (SEVERITY_ORDER.get(x.get("severity") or "low", 9), x["identifier"]))
    prog(f"爬虫完成，合并去重后 {len(results)} 条漏洞")
    return results


def write_vulnerabilities_json(work_dir, vulns: list[dict[str, Any]], component: str) -> Path:
    from pathlib import Path

    path = Path(work_dir) / "vulnerabilities.json"
    path.write_text(
        json.dumps(
            {"accepted": True, "component": component, "vulnerabilities": vulns},
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    return path
