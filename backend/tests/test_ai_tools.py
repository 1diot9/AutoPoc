"""ai_tools catalog / wrapper / invoke_count."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from app.services import ai_tools, paths


def test_normalize_tool_name() -> None:
    assert ai_tools.normalize_tool_name("LDAP Helper") == "ldap-helper"
    assert ai_tools.normalize_tool_name("a") == ""
    assert ai_tools.normalize_tool_name("catalog") == ""


def test_catalog_upsert_and_invoke(tmp_path: Path, monkeypatch) -> None:
    root = tmp_path / "tools"
    root.mkdir()

    monkeypatch.setattr(paths, "ai_tools_dir", lambda: root)
    monkeypatch.setattr(paths, "ai_tools_catalog_path", lambda: root / "catalog.json")

    def _tool_dir(name: str) -> Path:
        p = root / name
        p.mkdir(parents=True, exist_ok=True)
        return p

    monkeypatch.setattr(paths, "ai_tool_dir", _tool_dir)

    tool_dir = _tool_dir("ldap-helper")
    (tool_dir / "src").mkdir(parents=True)
    (tool_dir / "src" / "main.py").write_text(
        "import sys\nprint('ok')\nsys.exit(0)\n",
        encoding="utf-8",
    )
    meta = {
        "name": "ldap-helper",
        "summary": "test",
        "tags": ["ldap"],
        "entry": "src/main.py",
        "version": 1,
        "provenance": "ai",
    }
    (tool_dir / "meta.json").write_text(
        json.dumps(meta, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    name = ai_tools.upsert_catalog_from_meta(meta, vuln_id=42)
    assert name == "ldap-helper"
    assert (tool_dir / "bin" / "run").is_file()
    assert ai_tools.validate_ai_tool_dir("ldap-helper") == []

    count = ai_tools.record_invoke("ldap-helper")
    assert count == 1
    catalog = ai_tools.load_catalog()
    assert catalog["tools"]["ldap-helper"]["invoke_count"] == 1
    assert 42 in catalog["tools"]["ldap-helper"]["created_from_vuln_ids"]

    proc = subprocess.run(
        [sys.executable, str(tool_dir / "bin" / "run")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    catalog2 = ai_tools.load_catalog()
    assert catalog2["tools"]["ldap-helper"]["invoke_count"] == 2
