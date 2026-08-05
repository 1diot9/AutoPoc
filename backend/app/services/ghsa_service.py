"""GitHub Global Advisories (GHSA) 拉取与映射，供 discover 补漏脚本复用。"""

from __future__ import annotations

import json
import os
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx

from ..component_label import normalize_component_label
from ..vuln_types import resolve_vuln_type_and_severity

GHSA_ADVISORIES = "https://api.github.com/advisories"
DEFAULT_ECOSYSTEMS = ("maven", "npm", "pip")
DEFAULT_SINCE_DAYS = 365 * 3  # 近 3 年
_CVE_RE = re.compile(r"CVE-\d{4}-\d+", re.I)
_GHSA_RE = re.compile(r"GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}", re.I)


def since_date(days: int = DEFAULT_SINCE_DAYS) -> str:
    """UTC 日期 YYYY-MM-DD（不含时刻），用于 published=> 过滤。"""
    dt = datetime.now(timezone.utc) - timedelta(days=max(1, int(days)))
    return dt.strftime("%Y-%m-%d")


def _github_headers() -> dict[str, str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _pick_identifier(adv: dict[str, Any]) -> str:
    cve = adv.get("cve_id")
    if isinstance(cve, str) and cve.strip():
        return cve.strip().upper()
    for ident in adv.get("identifiers") or []:
        if not isinstance(ident, dict):
            continue
        value = str(ident.get("value") or "").strip()
        if ident.get("type") == "CVE" and value:
            return value.upper()
    ghsa = adv.get("ghsa_id")
    if isinstance(ghsa, str) and ghsa.strip():
        return ghsa.strip().upper()
    for ident in adv.get("identifiers") or []:
        if not isinstance(ident, dict):
            continue
        value = str(ident.get("value") or "").strip()
        if ident.get("type") == "GHSA" and value:
            return value.upper()
    return "UNKNOWN"


def _merge_key(identifier: str) -> str:
    text = (identifier or "").strip()
    m = _CVE_RE.search(text)
    if m:
        return m.group(0).upper()
    m = _GHSA_RE.search(text)
    if m:
        return m.group(0).upper()
    return text.upper() or "UNKNOWN"


def _affected_versions(adv: dict[str, Any], ecosystem: str | None = None) -> str | None:
    parts: list[str] = []
    for block in adv.get("vulnerabilities") or []:
        if not isinstance(block, dict):
            continue
        pkg = block.get("package") or {}
        eco = (pkg.get("ecosystem") or "").lower()
        if ecosystem and eco and eco != ecosystem.lower():
            continue
        name = pkg.get("name") or ""
        rng = block.get("vulnerable_version_range") or ""
        patched = block.get("first_patched_version")
        chunk = f"{name} {rng}".strip() if name or rng else ""
        if patched:
            chunk = f"{chunk}; fixed {patched}".strip("; ")
        if chunk:
            parts.append(chunk)
        if len(parts) >= 3:
            break
    if not parts:
        return None
    text = "; ".join(parts)
    return text[:500]


def _component_from_advisory(adv: dict[str, Any], fallback: str | None) -> str | None:
    for block in adv.get("vulnerabilities") or []:
        if not isinstance(block, dict):
            continue
        pkg = block.get("package") or {}
        name = pkg.get("name")
        if isinstance(name, str) and name.strip():
            # Maven coordinates → artifact; npm/pip → package name
            short = name.split(":")[-1].strip()
            label = normalize_component_label(short) or short[:256]
            if label:
                return label
    if fallback:
        return normalize_component_label(fallback) or fallback.strip()[:256] or None
    return None


def advisory_to_vuln_record(
    adv: dict[str, Any],
    *,
    keyword: str | None = None,
    ecosystem: str | None = None,
) -> dict[str, Any]:
    """将 GHSA advisory 映射为 vulnerabilities.json 条目（不含 severity）。"""
    summary = (adv.get("summary") or "").strip()
    description = (adv.get("description") or "").strip()
    text = summary or description
    if len(text) > 500:
        text = text[:497] + "..."
    identifier = _pick_identifier(adv)
    title = (summary.split("\n")[0] if summary else identifier)[:500]
    source_url = adv.get("html_url") or (
        f"https://github.com/advisories/{adv.get('ghsa_id')}" if adv.get("ghsa_id") else None
    )
    draft = {
        "identifier": identifier,
        "title": title,
        "summary": text or title,
        "component": _component_from_advisory(adv, keyword),
        "source_url": source_url,
        "affected_versions": _affected_versions(adv, ecosystem),
    }
    vtype, _severity = resolve_vuln_type_and_severity(draft)
    draft["vuln_type"] = vtype
    return draft


def fetch_advisories_for_package(
    package: str,
    *,
    ecosystem: str,
    published_since: str,
    per_page: int = 100,
    max_pages: int = 5,
    client: httpx.Client | None = None,
) -> list[dict[str, Any]]:
    """分页拉取某生态下 affects=package 且 published>=since 的 reviewed advisories。"""
    owns_client = client is None
    if owns_client:
        client = httpx.Client(timeout=45.0, headers=_github_headers())
    assert client is not None
    out: list[dict[str, Any]] = []
    after: str | None = None
    try:
        for _ in range(max(1, max_pages)):
            params: dict[str, Any] = {
                "affects": package,
                "ecosystem": ecosystem,
                "type": "reviewed",
                "published": f">{published_since}",
                "per_page": min(max(1, per_page), 100),
                "sort": "published",
                "direction": "desc",
            }
            if after:
                params["after"] = after
            r = client.get(GHSA_ADVISORIES, params=params)
            if r.status_code == 404:
                break
            if r.status_code != 200:
                break
            batch = r.json()
            if not isinstance(batch, list) or not batch:
                break
            out.extend(batch)
            link = r.headers.get("link") or ""
            # Link: <...&after=CURSOR>; rel="next"
            m = re.search(r'[?&]after=([^&>]+)[^>]*>;\s*rel="next"', link)
            if not m:
                break
            after = m.group(1)
            if len(batch) < params["per_page"]:
                break
    finally:
        if owns_client:
            client.close()
    return out


def crawl_ghsa(
    keyword: str,
    *,
    ecosystems: tuple[str, ...] | list[str] = DEFAULT_ECOSYSTEMS,
    since_days: int = DEFAULT_SINCE_DAYS,
    affects: list[str] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """
    按关键词/包名拉取近 since_days 天 GHSA，合并去重。
    返回 (vuln_records, meta)。
    """
    kw = (keyword or "").strip()
    packages = [p.strip() for p in (affects or []) if p and str(p).strip()]
    if kw and kw not in packages:
        packages.insert(0, kw)
    # 去重保序
    seen_pkg: set[str] = set()
    uniq_packages: list[str] = []
    for p in packages:
        key = p.lower()
        if key in seen_pkg:
            continue
        seen_pkg.add(key)
        uniq_packages.append(p)

    published_since = since_date(since_days)
    merged: dict[str, dict[str, Any]] = {}
    errors: list[str] = []

    with httpx.Client(timeout=45.0, headers=_github_headers()) as client:
        for eco in ecosystems:
            eco_l = eco.strip().lower()
            if not eco_l:
                continue
            for pkg in uniq_packages:
                try:
                    advisories = fetch_advisories_for_package(
                        pkg,
                        ecosystem=eco_l,
                        published_since=published_since,
                        client=client,
                    )
                except httpx.HTTPError as exc:
                    errors.append(f"{eco_l}:{pkg}: {exc}")
                    continue
                for adv in advisories:
                    if not isinstance(adv, dict):
                        continue
                    if adv.get("withdrawn_at"):
                        continue
                    rec = advisory_to_vuln_record(adv, keyword=kw or pkg, ecosystem=eco_l)
                    key = _merge_key(rec["identifier"])
                    if key == "UNKNOWN":
                        continue
                    merged.setdefault(key, rec)

    results = list(merged.values())
    results.sort(key=lambda x: (x.get("identifier") or "").upper())
    meta = {
        "since": published_since,
        "since_days": since_days,
        "ecosystems": list(ecosystems),
        "packages": uniq_packages,
        "fetched": len(results),
        "errors": errors,
    }
    return results, meta


def collect_skip_keys(
    baseline_path: Path | None = None,
    known_path: Path | None = None,
) -> set[str]:
    """从 baseline / known JSON 收集应跳过的 CVE/GHSA/identifier 键。"""
    keys: set[str] = set()

    def add_ident(text: str | None) -> None:
        if not text:
            return
        keys.add(_merge_key(str(text)))

    def ingest_vuln_list(items: Any) -> None:
        if not isinstance(items, list):
            return
        for item in items:
            if not isinstance(item, dict):
                continue
            add_ident(item.get("identifier"))
            for alias in item.get("aliases") or []:
                if isinstance(alias, str):
                    add_ident(alias)

    for path in (baseline_path, known_path):
        if path is None or not path.is_file():
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(data, dict):
            continue
        ingest_vuln_list(data.get("vulnerabilities"))
        for cve in data.get("known_cves") or []:
            if isinstance(cve, str):
                add_ident(cve)

    return {k for k in keys if k and k != "UNKNOWN"}


def filter_new_vulns(
    vulns: list[dict[str, Any]],
    skip_keys: set[str],
) -> tuple[list[dict[str, Any]], int]:
    """去掉已在 skip_keys 中的条目；返回 (新洞列表, 跳过数)。"""
    out: list[dict[str, Any]] = []
    skipped = 0
    seen: set[str] = set()
    for rec in vulns:
        key = _merge_key(str(rec.get("identifier") or ""))
        if key in skip_keys or key in seen or key == "UNKNOWN":
            skipped += 1
            continue
        seen.add(key)
        # 确保不输出 severity
        clean = {k: v for k, v in rec.items() if k != "severity"}
        out.append(clean)
    return out, skipped


def write_ghsa_output(
    path: Path,
    vulns: list[dict[str, Any]],
    *,
    component: str | None,
    meta: dict[str, Any],
) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "accepted": True,
        "component": component or "",
        "vulnerabilities": vulns,
        "meta": meta,
    }
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return path
