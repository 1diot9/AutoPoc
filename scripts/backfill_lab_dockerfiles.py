#!/usr/bin/env python3
"""给只有 env.json、没有 Dockerfile 的靶场补一行 FROM stub。

扫描 data/jobs/*/vulns/*/docker/（以及跑分 workspace），按 env.json → image 写入：

  FROM repo:tag

已有 Dockerfile / build/Dockerfile 的目录跳过。

用法:
  python scripts/backfill_lab_dockerfiles.py           # dry-run
  python scripts/backfill_lab_dockerfiles.py --apply   # 落盘
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]


def find_lab_dockerfile(work: Path) -> Path | None:
    for rel in ("build/Dockerfile", "Dockerfile"):
        path = work / rel
        if path.is_file():
            return path
    try:
        found = sorted(
            (
                p
                for p in work.rglob("Dockerfile")
                if p.is_file() and "_memory" not in p.parts and "logs" not in p.parts
            ),
            key=lambda p: (len(p.relative_to(work).parts), str(p)),
        )
    except OSError:
        return None
    return found[0] if found else None


def load_env(work: Path) -> dict[str, Any] | None:
    path = work / "env.json"
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def normalize_image(raw: Any) -> str | None:
    if not isinstance(raw, str):
        return None
    img = raw.strip().split()[0] if raw.strip() else ""
    if not img or "\n" in img or "\r" in img or len(img) > 512:
        return None
    if img.startswith("-") or img.startswith("."):
        return None
    return img


def read_identifier(work: Path) -> str:
    vuln = work / "vuln.json"
    if vuln.is_file():
        try:
            meta = json.loads(vuln.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            meta = None
        if isinstance(meta, dict):
            ident = str(meta.get("identifier") or "").strip()
            if ident:
                return ident
    return work.parent.name


def iter_docker_dirs(data_dir: Path) -> list[Path]:
    dirs: list[Path] = []
    jobs = data_dir / "jobs"
    if jobs.is_dir():
        dirs.extend(sorted(jobs.glob("*/vulns/*/docker")))
    bench = data_dir / "benchmark" / "runs"
    if bench.is_dir():
        dirs.extend(sorted(bench.glob("*/workspace/vulns/*/docker")))
    return [p for p in dirs if p.is_dir()]


def plan_backfill(work: Path) -> tuple[str, str, str]:
    """返回 (action, identifier, detail)。action: skip / write / error。"""
    ident = read_identifier(work)
    existing = find_lab_dockerfile(work)
    if existing is not None:
        return "skip", ident, f"已有 {existing.relative_to(work).as_posix()}"
    env = load_env(work)
    if env is None:
        return "skip", ident, "无 env.json"
    image = normalize_image(env.get("image"))
    if not image:
        return "error", ident, "env.json 无可用 image"
    return "write", ident, image


def write_stub(work: Path, image: str) -> Path:
    path = work / "Dockerfile"
    path.write_text(f"FROM {image}\n", encoding="utf-8")
    return path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="补写公开镜像靶场的 Dockerfile stub")
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=ROOT / "data",
        help="运行时数据目录（默认仓库 data/）",
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="真正写入；默认只打印将要补写的目录",
    )
    args = parser.parse_args(argv)

    data_dir = args.data_dir.resolve()
    if not data_dir.is_dir():
        print(f"数据目录不存在：{data_dir}", file=sys.stderr)
        return 1

    wrote = skipped = errors = 0
    for work in iter_docker_dirs(data_dir):
        action, ident, detail = plan_backfill(work)
        rel = work.relative_to(data_dir).as_posix()
        if action == "skip":
            skipped += 1
            continue
        if action == "error":
            errors += 1
            print(f"SKIP {ident}  {rel}  ({detail})")
            continue
        wrote += 1
        prefix = "WRITE" if args.apply else "DRY"
        print(f"{prefix} {ident}  {rel}  FROM {detail}")
        if args.apply:
            write_stub(work, detail)

    mode = "已写入" if args.apply else "dry-run（未写入，加 --apply 落盘）"
    print(
        f"\n{mode}：待补 {wrote}，已有 Dockerfile 或无 env.json 跳过 {skipped}，缺镜像名 {errors}"
    )
    return 1 if errors and wrote == 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
