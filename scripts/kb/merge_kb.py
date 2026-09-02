#!/usr/bin/env python3
"""将贡献者知识库 zip 按 identifier 补缺合并进种子包 autopoc-kb-completed.zip。

用法:
  ./scripts/kb/merge-kb.sh path/to/my-export.zip
  python scripts/kb/merge_kb.py path/to/my-export.zip --dry-run
  python scripts/kb/merge_kb.py path/to/my-export.zip --json

不依赖 backend / app.db；仅用标准库。
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
import tempfile
import zipfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

SEED_KB_ZIP_NAME = "autopoc-kb-completed.zip"
_SAFE_SLUG = re.compile(r"[^a-z0-9._-]+")
_POC_NOISE_NAMES = frozenset(
    {
        "result.json",
        "env.json",
        "vuln.json",
        "failure_reason.md",
        "memory_update.md",
        "memory_candidate.json",
        "review_feedback.md",
    }
)


@dataclass
class EntryInfo:
    identifier: str
    slug: str
    title: str = ""
    component: str = ""
    severity: str = ""
    mode: str = ""
    path: Path | None = None


@dataclass
class MergeResult:
    added: list[EntryInfo] = field(default_factory=list)
    skipped: list[EntryInfo] = field(default_factory=list)
    replaced: list[EntryInfo] = field(default_factory=list)
    failed: list[tuple[str, str]] = field(default_factory=list)  # (slug_or_id, reason)
    output: Path | None = None
    dry_run: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {
            "added": [asdict(e) | {"path": None} for e in self.added],
            "skipped": [asdict(e) | {"path": None} for e in self.skipped],
            "replaced": [asdict(e) | {"path": None} for e in self.replaced],
            "failed": [{"id": i, "reason": r} for i, r in self.failed],
            "output": str(self.output) if self.output else None,
            "dry_run": self.dry_run,
            "counts": {
                "added": len(self.added),
                "skipped": len(self.skipped),
                "replaced": len(self.replaced),
                "failed": len(self.failed),
            },
        }


def repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def default_base_zip() -> Path:
    return repo_root() / SEED_KB_ZIP_NAME


def slug_for_identifier(identifier: str, fallback: str = "unknown") -> str:
    raw = (identifier or "").strip().replace("/", "_").replace("\\", "_")
    slug = _SAFE_SLUG.sub("-", raw.casefold()).strip(".-_")
    return slug or fallback


def load_json(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def _is_poc_noise(path: Path) -> bool:
    name = path.name
    if name.startswith(".") or name.startswith("_"):
        return True
    if name in _POC_NOISE_NAMES:
        return True
    return False


def _has_poc_files(poc: Path) -> bool:
    if not poc.is_dir():
        return False
    for p in poc.iterdir():
        if _is_poc_noise(p):
            continue
        if p.is_file() and p.stat().st_size > 0:
            return True
        if p.is_dir() and any(
            x.is_file() and not _is_poc_noise(x) and x.stat().st_size > 0
            for x in p.rglob("*")
            if not any(part.startswith(".") for part in x.relative_to(p).parts)
        ):
            return True
    return False


def _has_nuclei_templates(nuclei: Path) -> bool:
    if not nuclei.is_dir():
        return False
    return any(p.is_file() and p.stat().st_size > 0 for p in nuclei.glob("*.y*ml"))


def validate_entry(entry_dir: Path) -> tuple[list[str], list[str]]:
    """轻量校验 completed 硬条件。返回 (errors, warnings)。"""
    errors: list[str] = []
    warnings: list[str] = []
    meta = load_json(entry_dir / "meta.json")
    if not meta:
        errors.append("缺少有效 meta.json")
        return errors, warnings
    if not str(meta.get("identifier") or "").strip():
        errors.append("meta.identifier 为空")

    report = entry_dir / "report.md"
    if not (report.is_file() and report.stat().st_size > 0):
        errors.append("缺少非空 report.md")
    if not _has_poc_files(entry_dir / "poc"):
        errors.append("缺少 poc/ 可运行文件")
    if not _has_nuclei_templates(entry_dir / "nuclei"):
        errors.append("缺少 nuclei/*.yaml")

    result = load_json(entry_dir / "result.json") or {}
    if str(result.get("reproduction_result") or "").strip().lower() != "success":
        errors.append("result.reproduction_result 不是 success")
    if str(result.get("nuclei_result") or "").strip().lower() != "hit":
        errors.append("result.nuclei_result 不是 hit")

    mode = str(meta.get("mode") or "natural_language")
    export_parts = meta.get("export_parts") if isinstance(meta.get("export_parts"), dict) else {}
    if mode == "closed_source":
        docs = entry_dir / "docs"
        if not docs.is_dir() or not any(docs.rglob("*")):
            if export_parts.get("docs") is False:
                warnings.append("导出时未包含 docs/")
            else:
                warnings.append("闭源条目缺少 docs/")

    return errors, warnings


def iter_kb_entry_dirs(root: Path) -> list[Path]:
    """从解压根或目录找出含 meta.json 的条目（支持 kb/{slug}/ 或 {slug}/）。"""
    if not root.exists():
        return []
    if (root / "meta.json").is_file():
        return [root]
    entries: list[Path] = []
    seen: set[Path] = set()
    for base in (root / "kb", root):
        if not base.is_dir():
            continue
        for child in sorted(base.iterdir()):
            if not child.is_dir() or child.name.startswith("."):
                continue
            if child.name.lower() in {"readme.md", "readme"}:
                continue
            if (child / "meta.json").is_file():
                resolved = child.resolve()
                if resolved not in seen:
                    seen.add(resolved)
                    entries.append(child)
    return entries


def entry_info_from_dir(entry_dir: Path) -> EntryInfo | None:
    meta = load_json(entry_dir / "meta.json") or {}
    identifier = str(meta.get("identifier") or "").strip()
    if not identifier:
        return None
    slug = slug_for_identifier(identifier, fallback=entry_dir.name)
    return EntryInfo(
        identifier=identifier,
        slug=slug,
        title=str(meta.get("title") or "").strip(),
        component=str(meta.get("component") or "").strip(),
        severity=str(meta.get("severity") or "").strip(),
        mode=str(meta.get("mode") or "").strip(),
        path=entry_dir,
    )


def extract_zip(zip_path: Path, dest: Path) -> None:
    with zipfile.ZipFile(zip_path, "r") as zf:
        for info in zf.infolist():
            name = info.filename
            if name.startswith("/") or ".." in name.split("/"):
                continue
            zf.extract(info, dest)


def load_entries_from_tree(root: Path) -> dict[str, EntryInfo]:
    """identifier.casefold() -> EntryInfo。同 key 后者覆盖（后写优先）。"""
    by_id: dict[str, EntryInfo] = {}
    for entry_dir in iter_kb_entry_dirs(root):
        info = entry_info_from_dir(entry_dir)
        if info is None:
            continue
        by_id[info.identifier.casefold()] = info
    return by_id


def load_entries_from_zip(zip_path: Path, dest: Path) -> dict[str, EntryInfo]:
    if not zip_path.is_file():
        return {}
    extract_zip(zip_path, dest)
    return load_entries_from_tree(dest)


def copy_entry_tree(src: Path, dst: Path) -> None:
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(
        src,
        dst,
        ignore=shutil.ignore_patterns(".*", "__pycache__", ".DS_Store"),
    )


def write_kb_zip(entries: dict[str, EntryInfo], output: Path) -> None:
    """将条目树打包为 kb/{slug}/… zip。"""
    output.parent.mkdir(parents=True, exist_ok=True)
    tmp = output.with_suffix(output.suffix + ".tmp")
    try:
        with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as zf:
            for key in sorted(entries, key=lambda k: entries[k].slug):
                info = entries[key]
                assert info.path is not None
                prefix = f"kb/{info.slug}"
                for p in sorted(info.path.rglob("*")):
                    if not p.is_file():
                        continue
                    if p.name.startswith(".") or p.name == ".DS_Store":
                        continue
                    if any(part.startswith(".") for part in p.relative_to(info.path).parts):
                        continue
                    arc = f"{prefix}/{p.relative_to(info.path).as_posix()}"
                    zf.write(p, arc)
        tmp.replace(output)
    finally:
        if tmp.exists():
            tmp.unlink(missing_ok=True)


def merge_kb(
    *,
    base_zip: Path,
    incoming_zip: Path,
    output: Path,
    replace: bool = False,
    dry_run: bool = False,
) -> MergeResult:
    result = MergeResult(dry_run=dry_run)
    result.output = output
    if not incoming_zip.is_file():
        result.failed.append((str(incoming_zip), "incoming zip 不存在"))
        return result

    with tempfile.TemporaryDirectory(prefix="autopoc_kb_merge_") as tmp_str:
        tmp = Path(tmp_str)
        base_root = tmp / "base"
        inc_root = tmp / "incoming"
        out_root = tmp / "out" / "kb"
        base_root.mkdir(parents=True)
        inc_root.mkdir(parents=True)
        out_root.mkdir(parents=True)

        base_entries = load_entries_from_zip(base_zip, base_root) if base_zip.is_file() else {}
        # 先把 base 拷到 out（用 slug 目录名）
        merged: dict[str, EntryInfo] = {}
        for key, info in base_entries.items():
            assert info.path is not None
            dest = out_root / info.slug
            copy_entry_tree(info.path, dest)
            merged[key] = EntryInfo(
                identifier=info.identifier,
                slug=info.slug,
                title=info.title,
                component=info.component,
                severity=info.severity,
                mode=info.mode,
                path=dest,
            )

        extract_zip(incoming_zip, inc_root)
        for entry_dir in iter_kb_entry_dirs(inc_root):
            info = entry_info_from_dir(entry_dir)
            if info is None:
                result.failed.append((entry_dir.name, "meta.identifier 为空或无效"))
                continue
            errors, _warnings = validate_entry(entry_dir)
            if errors:
                result.failed.append((info.identifier or entry_dir.name, "; ".join(errors)))
                continue

            key = info.identifier.casefold()
            if key in merged and not replace:
                result.skipped.append(info)
                continue

            dest = out_root / info.slug
            occupying = next(
                (
                    m
                    for m in merged.values()
                    if m.path is not None and m.path.resolve() == dest.resolve()
                ),
                None,
            )
            if occupying is not None and occupying.identifier.casefold() != key:
                dest = out_root / f"{info.slug}-{key[:8]}"

            was_replace = key in merged and replace
            if was_replace:
                old = merged[key]
                if (
                    old.path is not None
                    and old.path.resolve() != dest.resolve()
                    and old.path.exists()
                ):
                    shutil.rmtree(old.path, ignore_errors=True)

            copy_entry_tree(entry_dir, dest)
            new_info = EntryInfo(
                identifier=info.identifier,
                slug=dest.name,
                title=info.title,
                component=info.component,
                severity=info.severity,
                mode=info.mode,
                path=dest,
            )
            merged[key] = new_info
            if was_replace:
                result.replaced.append(new_info)
            else:
                result.added.append(new_info)

        if dry_run:
            result.output = output
            return result

        write_kb_zip(merged, output)
        result.output = output
        return result


def format_entry_line(info: EntryInfo) -> str:
    parts = [info.identifier]
    if info.component:
        parts.append(f"component={info.component}")
    if info.severity:
        parts.append(f"severity={info.severity}")
    parts.append(f"slug={info.slug}")
    if info.title:
        parts.append(info.title)
    return "  " + "  ".join(parts)


def print_human(result: MergeResult) -> None:
    if result.added:
        print(f"新增 {len(result.added)} 条：")
        for e in result.added:
            print(format_entry_line(e))
    else:
        print("新增 0 条。")

    if result.replaced:
        print(f"覆盖 {len(result.replaced)} 条：")
        for e in result.replaced:
            print(format_entry_line(e))

    bits = [f"跳过 {len(result.skipped)}（已存在）", f"失败 {len(result.failed)}"]
    print("  ".join(bits))

    if result.failed:
        print("失败明细：")
        for ident, reason in result.failed:
            print(f"  {ident}: {reason}")

    if result.dry_run:
        print(f"dry-run：未写入 {result.output}")
    elif result.output:
        print(f"已写入：{result.output}")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="将贡献者知识库 zip 合并进 autopoc-kb-completed.zip（按 identifier 补缺）"
    )
    p.add_argument("incoming", type=Path, help="贡献者导出的知识库 zip")
    p.add_argument(
        "--base",
        type=Path,
        default=None,
        help=f"基准种子 zip（默认仓库根 {SEED_KB_ZIP_NAME}）",
    )
    p.add_argument(
        "--output",
        type=Path,
        default=None,
        help="输出 zip（默认写回 --base）",
    )
    p.add_argument(
        "--replace",
        action="store_true",
        help="覆盖同 identifier 的已有条目（默认跳过）",
    )
    p.add_argument(
        "--dry-run",
        action="store_true",
        help="只打印合并计划，不写盘",
    )
    p.add_argument(
        "--json",
        action="store_true",
        help="以 JSON 输出合并结果（含新增清单）",
    )
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    base = args.base or default_base_zip()
    output = args.output or base
    incoming = args.incoming

    result = merge_kb(
        base_zip=base,
        incoming_zip=incoming,
        output=output,
        replace=args.replace,
        dry_run=args.dry_run,
    )

    if args.json:
        print(json.dumps(result.as_dict(), ensure_ascii=False, indent=2))
    else:
        print_human(result)

    # incoming 不存在或全部失败且无新增时非 0；有失败但仍有写入也返回 1 提示审核
    if any(r == "incoming zip 不存在" for _, r in result.failed):
        return 2
    if result.failed and not result.added and not result.replaced:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
