#!/usr/bin/env python3
"""抽检已 completed 漏洞产物（启发式基线，非靶场金标准）。

用法:
  python scripts/metrics/eval_baseline.py
  python scripts/metrics/eval_baseline.py --limit 10
  python scripts/metrics/eval_baseline.py --ids 12,34,56
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BACKEND = ROOT / "backend"
sys.path.insert(0, str(BACKEND))

from app.models import SessionLocal, Vulnerability, init_db  # noqa: E402
from app.services import paths  # noqa: E402
from app.services.metrics import heuristic_artifact_checks  # noqa: E402


def _poc_help(poc_dir: Path) -> str | None:
    py_files = sorted(poc_dir.glob("*.py"))
    if not py_files:
        return None
    # 优先非 __ 开头
    candidates = [p for p in py_files if not p.name.startswith("_")] or py_files
    script = candidates[0]
    try:
        proc = subprocess.run(
            [sys.executable, str(script), "-h"],
            cwd=str(poc_dir),
            capture_output=True,
            text=True,
            timeout=20,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    out = (proc.stdout or "") + (proc.stderr or "")
    return out.strip() or None


def _nuclei_texts(nuclei_dir: Path) -> list[str]:
    if not nuclei_dir.is_dir():
        return []
    texts: list[str] = []
    for p in sorted(nuclei_dir.glob("*.y*ml")):
        try:
            texts.append(p.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
    return texts


def sample_vulns(limit: int, ids: list[int] | None) -> list[Vulnerability]:
    with SessionLocal() as db:
        q = db.query(Vulnerability).filter(Vulnerability.status == "completed")
        if ids:
            q = q.filter(Vulnerability.id.in_(ids))
        else:
            q = q.order_by(Vulnerability.updated_at.desc())
        rows = q.limit(limit).all()
        # detach fields we need
        return list(rows)


def main() -> int:
    parser = argparse.ArgumentParser(description="Baseline sample of completed vulns")
    parser.add_argument("--limit", type=int, default=10)
    parser.add_argument("--ids", type=str, default="", help="comma-separated vuln ids")
    parser.add_argument(
        "--out",
        type=str,
        default="",
        help="optional JSON report path (default data/metrics/baseline_sample.json)",
    )
    args = parser.parse_args()
    init_db()

    ids = [int(x) for x in args.ids.split(",") if x.strip().isdigit()] or None
    vulns = sample_vulns(max(1, args.limit), ids)
    results: list[dict] = []
    for v in vulns:
        report = paths.report_path(v.job_id, v.id)
        poc_dir = paths.poc_dir(v.job_id, v.id)
        nuclei_dir = paths.nuclei_dir(v.job_id, v.id)
        report_text = ""
        if report.is_file():
            report_text = report.read_text(encoding="utf-8", errors="replace")
        help_text = _poc_help(poc_dir)
        nuclei = _nuclei_texts(nuclei_dir)
        check = heuristic_artifact_checks(
            report_text=report_text,
            poc_help=help_text,
            nuclei_yamls=nuclei,
        )
        results.append(
            {
                "vuln_id": v.id,
                "identifier": v.identifier,
                "component": v.component,
                "review_forced_pass": bool(getattr(v, "review_forced_pass", False)),
                "review_rounds": int(getattr(v, "review_rounds", 0) or 0),
                "verdict": check["verdict"],
                "issues": check["issues"],
                "has_poc_help": bool(help_text),
                "nuclei_count": len(nuclei),
            }
        )

    usable = sum(1 for r in results if r["verdict"] == "ok")
    partial = sum(1 for r in results if r["verdict"] == "partial")
    unusable = sum(1 for r in results if r["verdict"] == "unusable")
    summary = {
        "sampled": len(results),
        "ok": usable,
        "partial": partial,
        "unusable": unusable,
        "unusable_rate": round(unusable / len(results), 3) if results else None,
        "hint": (
            "若 unusable ≥ 3/10，优先保留 Reviewer；"
            "若质量尚可但 docker 常跳过，可插队 Memory。"
        ),
        "items": results,
    }

    out_path = Path(args.out) if args.out else (paths.metrics_dir() / "baseline_sample.json")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    print(json.dumps({k: summary[k] for k in ("sampled", "ok", "partial", "unusable", "unusable_rate", "hint")}, ensure_ascii=False, indent=2))
    print(f"wrote {out_path}")
    for r in results:
        print(
            f"- #{r['vuln_id']} {r['identifier']}: {r['verdict']} "
            f"issues={r['issues'] or '-'}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
