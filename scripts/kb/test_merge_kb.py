#!/usr/bin/env python3
"""merge_kb.py 轻量测试（标准库 unittest，不依赖 backend）。

用法:
  python scripts/test_merge_kb.py
  python -m unittest scripts.test_merge_kb
"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import merge_kb  # noqa: E402


def _write_valid_entry(entry_dir: Path, *, identifier: str, title: str = "t") -> None:
    entry_dir.mkdir(parents=True, exist_ok=True)
    meta = {
        "schema_version": 1,
        "mode": "natural_language",
        "identifier": identifier,
        "title": title,
        "component": "demo",
        "severity": "critical",
    }
    (entry_dir / "meta.json").write_text(
        json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    (entry_dir / "result.json").write_text(
        json.dumps(
            {"reproduction_result": "success", "nuclei_result": "hit"},
            ensure_ascii=False,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (entry_dir / "report.md").write_text("# report\n", encoding="utf-8")
    poc = entry_dir / "poc"
    poc.mkdir()
    (poc / "exploit.py").write_text("print('ok')\n", encoding="utf-8")
    nuclei = entry_dir / "nuclei"
    nuclei.mkdir()
    (nuclei / "demo.yaml").write_text("id: demo\n", encoding="utf-8")


def _pack_kb_zip(zip_path: Path, entries: dict[str, str]) -> None:
    """entries: identifier -> title；打包为 kb/{slug}/…"""
    with tempfile.TemporaryDirectory() as tmp_str:
        root = Path(tmp_str) / "kb"
        for identifier, title in entries.items():
            slug = merge_kb.slug_for_identifier(identifier)
            _write_valid_entry(root / slug, identifier=identifier, title=title)
        with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
            for p in root.rglob("*"):
                if p.is_file():
                    zf.write(p, f"kb/{p.relative_to(root).as_posix()}")


class TestValidateEntry(unittest.TestCase):
    def test_valid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp) / "cve-1"
            _write_valid_entry(d, identifier="CVE-1")
            errors, warnings = merge_kb.validate_entry(d)
            self.assertEqual(errors, [])
            self.assertEqual(warnings, [])

    def test_missing_poc(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp) / "cve-1"
            _write_valid_entry(d, identifier="CVE-1")
            for p in (d / "poc").iterdir():
                p.unlink()
            (d / "poc").rmdir()
            errors, _ = merge_kb.validate_entry(d)
            self.assertTrue(any("poc" in e for e in errors))


class TestMergeKb(unittest.TestCase):
    def test_add_new_and_skip_existing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            base = tmp / "base.zip"
            incoming = tmp / "incoming.zip"
            out = tmp / "out.zip"
            _pack_kb_zip(base, {"CVE-2020-1": "old", "CVE-2020-2": "keep"})
            _pack_kb_zip(
                incoming,
                {"CVE-2020-1": "dup", "CVE-2024-9": "new"},
            )
            result = merge_kb.merge_kb(
                base_zip=base,
                incoming_zip=incoming,
                output=out,
                replace=False,
                dry_run=False,
            )
            self.assertEqual([e.identifier for e in result.added], ["CVE-2024-9"])
            self.assertEqual([e.identifier for e in result.skipped], ["CVE-2020-1"])
            self.assertEqual(result.failed, [])
            self.assertTrue(out.is_file())

            with tempfile.TemporaryDirectory() as extract_str:
                extract = Path(extract_str)
                merge_kb.extract_zip(out, extract)
                loaded = merge_kb.load_entries_from_tree(extract)
                self.assertEqual(
                    set(loaded),
                    {"cve-2020-1", "cve-2020-2", "cve-2024-9"},
                )

    def test_dry_run_no_write(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            base = tmp / "base.zip"
            incoming = tmp / "incoming.zip"
            out = tmp / "out.zip"
            _pack_kb_zip(base, {"CVE-1": "a"})
            _pack_kb_zip(incoming, {"CVE-2": "b"})
            result = merge_kb.merge_kb(
                base_zip=base,
                incoming_zip=incoming,
                output=out,
                dry_run=True,
            )
            self.assertEqual(len(result.added), 1)
            self.assertFalse(out.exists())
            self.assertTrue(result.dry_run)

    def test_validation_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            base = tmp / "base.zip"
            incoming = tmp / "incoming.zip"
            out = tmp / "out.zip"
            _pack_kb_zip(base, {"CVE-1": "a"})
            # 手工打一个缺 nuclei 的条目
            with tempfile.TemporaryDirectory() as build_str:
                root = Path(build_str) / "kb" / "cve-bad"
                _write_valid_entry(root, identifier="CVE-BAD")
                for p in (root / "nuclei").iterdir():
                    p.unlink()
                with zipfile.ZipFile(incoming, "w", zipfile.ZIP_DEFLATED) as zf:
                    for p in root.rglob("*"):
                        if p.is_file():
                            zf.write(p, f"kb/{p.relative_to(root.parent).as_posix()}")
            result = merge_kb.merge_kb(
                base_zip=base,
                incoming_zip=incoming,
                output=out,
            )
            self.assertEqual(result.added, [])
            self.assertEqual(len(result.failed), 1)
            self.assertIn("nuclei", result.failed[0][1])

    def test_replace(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            base = tmp / "base.zip"
            incoming = tmp / "incoming.zip"
            out = tmp / "out.zip"
            _pack_kb_zip(base, {"CVE-1": "old-title"})
            _pack_kb_zip(incoming, {"CVE-1": "new-title"})
            result = merge_kb.merge_kb(
                base_zip=base,
                incoming_zip=incoming,
                output=out,
                replace=True,
            )
            self.assertEqual(len(result.replaced), 1)
            self.assertEqual(result.added, [])
            with tempfile.TemporaryDirectory() as extract_str:
                extract = Path(extract_str)
                merge_kb.extract_zip(out, extract)
                info = merge_kb.load_entries_from_tree(extract)["cve-1"]
                self.assertEqual(info.title, "new-title")

    def test_missing_incoming(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            result = merge_kb.merge_kb(
                base_zip=tmp / "base.zip",
                incoming_zip=tmp / "nope.zip",
                output=tmp / "out.zip",
            )
            self.assertTrue(result.failed)
            self.assertIn("不存在", result.failed[0][1])


if __name__ == "__main__":
    unittest.main()
