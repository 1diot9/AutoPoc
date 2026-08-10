#!/usr/bin/env python3
"""按组件统计已 completed 漏洞数量，输出 Markdown 表格。

用法:
  python scripts/metrics/list_completed_by_component.py
  python scripts/metrics/list_completed_by_component.py --out data/metrics/completed_by_component.md
  python scripts/metrics/list_completed_by_component.py --include-forced
  python scripts/metrics/list_completed_by_component.py --json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BACKEND = ROOT / "backend"
sys.path.insert(0, str(BACKEND))

from app.models import ComponentJob, SessionLocal, Vulnerability, init_db  # noqa: E402


def collect_counts(*, include_forced: bool) -> list[dict[str, object]]:
    with SessionLocal() as db:
        query = (
            db.query(Vulnerability.component)
            .join(Vulnerability.job)
            .filter(ComponentJob.mode != "benchmark")
            .filter(Vulnerability.status == "completed")
            .filter(Vulnerability.component.isnot(None))
            .filter(Vulnerability.component != "")
        )
        if not include_forced:
            query = query.filter(Vulnerability.review_forced_pass.is_(False))
        rows = query.all()

    counts: dict[str, int] = {}
    canonical: dict[str, str] = {}
    for (raw,) in rows:
        comp = str(raw or "").strip()
        if not comp:
            continue
        key = comp.casefold()
        if key not in canonical:
            canonical[key] = comp
        counts[key] = counts.get(key, 0) + 1

    items = [
        {"component": canonical[k], "count": counts[k]}
        for k in canonical
    ]
    items.sort(key=lambda x: (-int(x["count"]), str(x["component"]).casefold()))
    return items


def render_markdown(items: list[dict[str, object]]) -> str:
    total_vulns = sum(int(x["count"]) for x in items)
    lines = [
        "# 已完成漏洞 · 按组件统计",
        "",
        f"组件数：**{len(items)}** · 漏洞数：**{total_vulns}**",
        "",
        "| 组件 | 已完成数量 |",
        "| --- | ---: |",
    ]
    for item in items:
        comp = str(item["component"]).replace("|", "\\|")
        lines.append(f"| {comp} | {item['count']} |")
    if not items:
        lines.append("| （无） | 0 |")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="List completed vulnerability counts per component (Markdown table)"
    )
    parser.add_argument(
        "--include-forced",
        action="store_true",
        help="计入 review_forced_pass 的 completed（默认排除）",
    )
    parser.add_argument(
        "--out",
        type=str,
        default="",
        help="写入 Markdown 文件路径（默认打印到 stdout）",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="输出 JSON 而非 Markdown",
    )
    args = parser.parse_args()
    init_db()

    items = collect_counts(include_forced=bool(args.include_forced))
    if args.json:
        payload = {
            "component_count": len(items),
            "vuln_count": sum(int(x["count"]) for x in items),
            "include_forced": bool(args.include_forced),
            "items": items,
        }
        text = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    else:
        text = render_markdown(items)

    if args.out:
        out = Path(args.out)
        if not out.is_absolute():
            out = ROOT / out
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
        print(f"wrote {out}", file=sys.stderr)
    else:
        sys.stdout.write(text if text.endswith("\n") else text + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
