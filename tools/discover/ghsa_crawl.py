#!/usr/bin/env python3
"""GHSA 爬虫：近 N 天 GitHub Advisories，输出与 vulnerabilities.json 同构的新洞列表。

供自然语言 discover 第二轮 Codex 调用。相对 baseline / known 自动去重。

示例::

    python tools/discover/ghsa_crawl.py \\
      --keyword n8n \\
      --baseline vulnerabilities.json \\
      --known known_vulnerabilities.json \\
      --output ghsa_new.json
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path


def _ensure_backend_on_path() -> Path:
    """将仓库 backend/ 加入 sys.path，以便 import app.*。"""
    here = Path(__file__).resolve()
    root = here.parents[2]  # AutoPoc/
    backend = root / "backend"
    backend_s = str(backend)
    if backend_s not in sys.path:
        sys.path.insert(0, backend_s)
    return root


def main(argv: list[str] | None = None) -> int:
    _ensure_backend_on_path()
    from app.component_label import normalize_component_label
    from app.services.ghsa_service import (
        DEFAULT_ECOSYSTEMS,
        DEFAULT_SINCE_DAYS,
        collect_skip_keys,
        crawl_ghsa,
        filter_new_vulns,
        write_ghsa_output,
    )

    parser = argparse.ArgumentParser(
        description="Crawl GitHub Global Advisories (GHSA) for recent vulns; "
        "emit only entries not already in baseline/known lists."
    )
    parser.add_argument(
        "--keyword",
        required=True,
        help="Package / product keyword for affects= query (e.g. n8n, lodash)",
    )
    parser.add_argument(
        "--affects",
        action="append",
        default=[],
        help="Extra package name(s) for affects= (repeatable)",
    )
    parser.add_argument(
        "--ecosystems",
        default=",".join(DEFAULT_ECOSYSTEMS),
        metavar="{" + ",".join(DEFAULT_ECOSYSTEMS) + "}",
        help=f"生态，可逗号组合，默认 {','.join(DEFAULT_ECOSYSTEMS)}",
    )
    parser.add_argument(
        "--since-days",
        type=int,
        default=DEFAULT_SINCE_DAYS,
        help=f"Only advisories published in the last N days (default: {DEFAULT_SINCE_DAYS})",
    )
    parser.add_argument(
        "--baseline",
        type=Path,
        default=Path("vulnerabilities.json"),
        help="Existing vulnerabilities.json to dedupe against (default: ./vulnerabilities.json)",
    )
    parser.add_argument(
        "--known",
        type=Path,
        default=None,
        help="Optional known_vulnerabilities.json (identifiers + known_cves)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("ghsa_new.json"),
        help="Output path (default: ./ghsa_new.json)",
    )
    parser.add_argument(
        "--component",
        default=None,
        help="Top-level component label (default: normalized --keyword)",
    )
    args = parser.parse_args(argv)

    keyword = (args.keyword or "").strip()
    if not keyword:
        print("error: --keyword is required and must be non-empty", file=sys.stderr)
        return 2

    ecosystems = tuple(
        e.strip().lower() for e in str(args.ecosystems).split(",") if e.strip()
    )
    if not ecosystems:
        ecosystems = DEFAULT_ECOSYSTEMS

    baseline = args.baseline.expanduser()
    if not baseline.is_absolute():
        baseline = Path.cwd() / baseline
    known = args.known
    if known is not None:
        known = known.expanduser()
        if not known.is_absolute():
            known = Path.cwd() / known
    output = args.output.expanduser()
    if not output.is_absolute():
        output = Path.cwd() / output

    skip_keys = collect_skip_keys(baseline, known)
    vulns, meta = crawl_ghsa(
        keyword,
        ecosystems=ecosystems,
        since_days=args.since_days,
        affects=list(args.affects or []),
    )
    new_vulns, skipped = filter_new_vulns(vulns, skip_keys)
    meta = {
        **meta,
        "skipped": skipped,
        "new": len(new_vulns),
        "baseline": str(baseline) if baseline.is_file() else None,
        "known": str(known) if known and known.is_file() else None,
    }
    component = (
        normalize_component_label(args.component)
        or normalize_component_label(keyword)
        or keyword[:256]
    )
    write_ghsa_output(output, new_vulns, component=component, meta=meta)

    print(
        f"GHSA crawl: since={meta.get('since')} ecosystems={','.join(ecosystems)} "
        f"fetched={meta.get('fetched', 0)} new={len(new_vulns)} skipped={skipped} "
        f"→ {output}"
    )
    if meta.get("errors"):
        for err in meta["errors"][:5]:
            print(f"  warn: {err}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
