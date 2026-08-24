"""GitHub Global Advisories (GHSA) 拉取与映射，供 discover 补漏脚本复用。"""

from __future__ import annotations

import json
import os
import re
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx

from ..component_label import normalize_component_label
from ..vuln_types import resolve_vuln_type_and_severity

GHSA_ADVISORIES = "https://api.github.com/advisories"
DEFAULT_ECOSYSTEMS = ("maven", "npm", "pip", "composer", "go", "nuget", "rubygems", "rust")
DEFAULT_SINCE_DAYS = 365 * 3  # 近 3 年
# GitHub REST 主限额：未认证 60/h，PAT 认证 5000/h（按最大稳态速率 pacing）
_RATE_LIMIT_UNAUTH = 60
_RATE_LIMIT_AUTH = 5000
_RATE_LIMIT_MAX_RETRIES = 8
_CVE_RE = re.compile(r"CVE-\d{4}-\d+", re.I)
_GHSA_RE = re.compile(r"GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}", re.I)


def _has_github_token() -> bool:
    return bool(os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN"))


def _default_primary_limit() -> int:
    return _RATE_LIMIT_AUTH if _has_github_token() else _RATE_LIMIT_UNAUTH


class _GitHubRateLimiter:
    """按 GitHub 主限额最大稳态速率限速，并在 429 / remaining=0 时等到窗口重置。"""

    def __init__(self) -> None:
        limit = _default_primary_limit()
        self._limit = limit
        self._remaining: int | None = None
        self._reset_epoch: float | None = None
        self._min_interval = 3600.0 / max(1, limit)
        self._next_allowed_at = 0.0

    def wait_before_request(self) -> None:
        now = time.monotonic()
        delay = self._next_allowed_at - now
        if delay > 0:
            time.sleep(delay)

    def observe(self, response: httpx.Response) -> None:
        headers = response.headers
        limit_raw = headers.get("x-ratelimit-limit")
        remaining_raw = headers.get("x-ratelimit-remaining")
        reset_raw = headers.get("x-ratelimit-reset")
        if limit_raw and limit_raw.isdigit():
            self._limit = max(1, int(limit_raw))
            self._min_interval = 3600.0 / self._limit
        if remaining_raw is not None and remaining_raw.isdigit():
            self._remaining = int(remaining_raw)
        if reset_raw and reset_raw.isdigit():
            self._reset_epoch = float(reset_raw)

        # 最大稳态：两次请求至少间隔 3600/limit；若剩余配额紧张则按 reset 均摊
        interval = self._min_interval
        if (
            self._remaining is not None
            and self._reset_epoch is not None
            and self._remaining >= 0
        ):
            secs_left = max(0.0, self._reset_epoch - time.time())
            if self._remaining == 0:
                interval = max(interval, secs_left + 0.5)
            elif secs_left > 0:
                interval = max(interval, secs_left / max(self._remaining, 1))
        self._next_allowed_at = time.monotonic() + interval

    def sleep_for_rate_limit(self, response: httpx.Response) -> float:
        """根据 429/403 响应计算等待秒数并 sleep；返回实际等待秒数。"""
        headers = response.headers
        retry_after = headers.get("retry-after")
        wait = 0.0
        if retry_after:
            try:
                wait = float(retry_after)
            except ValueError:
                wait = 0.0
        if wait <= 0:
            reset_raw = headers.get("x-ratelimit-reset")
            if reset_raw and reset_raw.isdigit():
                wait = max(0.0, float(reset_raw) - time.time()) + 0.5
        if wait <= 0:
            wait = 60.0
        # 上限避免异常 header 卡死过久（主限额窗口最长约 1h）
        wait = min(wait, 3600.0)
        time.sleep(wait)
        self._next_allowed_at = time.monotonic()
        return wait


def _is_rate_limited(response: httpx.Response) -> bool:
    if response.status_code == 429:
        return True
    if response.status_code != 403:
        return False
    remaining = response.headers.get("x-ratelimit-remaining")
    if remaining == "0":
        return True
    body = (response.text or "").lower()
    return "rate limit" in body or "secondary rate" in body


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
            # Maven coordinates → artifact; npm/pip/composer → package name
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
    limiter: _GitHubRateLimiter | None = None,
) -> list[dict[str, Any]]:
    """分页拉取某生态下 affects=package 且 published>=since 的 reviewed advisories。"""
    owns_client = client is None
    if owns_client:
        client = httpx.Client(timeout=45.0, headers=_github_headers())
    assert client is not None
    rate = limiter or _GitHubRateLimiter()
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
            r: httpx.Response | None = None
            for attempt in range(_RATE_LIMIT_MAX_RETRIES):
                rate.wait_before_request()
                r = client.get(GHSA_ADVISORIES, params=params)
                rate.observe(r)
                if _is_rate_limited(r):
                    if attempt + 1 >= _RATE_LIMIT_MAX_RETRIES:
                        raise httpx.HTTPStatusError(
                            f"GitHub rate limit exceeded after {_RATE_LIMIT_MAX_RETRIES} retries",
                            request=r.request,
                            response=r,
                        )
                    rate.sleep_for_rate_limit(r)
                    continue
                break
            assert r is not None
            if r.status_code == 404:
                break
            if r.status_code != 200:
                raise httpx.HTTPStatusError(
                    f"GitHub advisories HTTP {r.status_code}",
                    request=r.request,
                    response=r,
                )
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
    limiter = _GitHubRateLimiter()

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
                        limiter=limiter,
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
        "rate_limit": {
            "assumed_limit_per_hour": limiter._limit,
            "min_interval_sec": round(limiter._min_interval, 4),
            "authenticated": _has_github_token(),
        },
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
