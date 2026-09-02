"""Docker memory：组件级通用知识，禁止 CVE/容器名/卷 ID 污染。"""

from __future__ import annotations

import json
from pathlib import Path

from app.services import docker_memory, paths


def _set_memory_root(monkeypatch, tmp_path: Path) -> Path:
    root = tmp_path / "memory" / "docker"
    monkeypatch.setattr(paths, "memory_dir", lambda: root)
    return root


def test_write_instruction_forbids_cve_specific_content(monkeypatch, tmp_path: Path) -> None:
    _set_memory_root(monkeypatch, tmp_path)
    text = docker_memory.format_memory_write_instruction("Confluence")
    assert "component-generic" in text or "组件" in text or "Forbidden" in text
    assert "CVE / GHSA" in text or "Forbidden" in text
    assert "autopoc-<slug>" in text
    assert "<affected-version>" in text
    assert "volume" in text.lower() or "卷" in text
    assert "FROM autopoc" in text or "autopoc-*" in text


def test_catalog_warns_not_to_copy_cve_names(monkeypatch, tmp_path: Path) -> None:
    _set_memory_root(monkeypatch, tmp_path)
    (docker_memory.component_dir("confluence") / "build.md").write_text(
        "# ok\n", encoding="utf-8"
    )
    text = docker_memory.format_memory_catalog_context("confluence")
    assert "component-generic" in text
    assert "CVE-specific" in text or "volume" in text.lower()
    assert "FROM autopoc" in text or "host-built" in text


def test_fallback_strips_identifier_and_image(monkeypatch, tmp_path: Path) -> None:
    _set_memory_root(monkeypatch, tmp_path)
    work = tmp_path / "docker"
    work.mkdir()
    (work / "env.json").write_text(
        json.dumps(
            {
                "image": "autopoc/cve-2023-22526:patched2",
                "lab_state": "ready",
                "runtime": "java",
                "notes": "container autopoc-cve-2023-22526 volume 4209131babcdef00",
            }
        ),
        encoding="utf-8",
    )
    (work / "failure_reason.md").write_text(
        "CVE-2023-22526 setup blocked; reuse autopoc-cve-2023-22526-postgres",
        encoding="utf-8",
    )
    body = docker_memory._fallback_body_from_work(
        work,
        component="Confluence",
        identifier="CVE-2023-22526",
        runtime="java",
    )
    assert "CVE-2023-22526" not in body
    assert "autopoc/cve-2023-22526" not in body
    assert "identifier:" not in body
    assert "image:" not in body.lower() or "`image`" not in body
    assert "lab_state" in body
    assert "<vuln-id>" in body or "autopoc-<" in body or "volume" in body.lower()
    # 长 hex 卷 ID 应被弱化
    assert "4209131babcdef00" not in body


def test_sanitize_memory_text_redacts_cve_and_autopoc_cve() -> None:
    raw = (
        "用 autopoc/cve-2023-22526:patched2 与 "
        "GHSA-xxxx-yyyy-zzzz / CS-12-1 命名容器"
    )
    out = docker_memory._sanitize_memory_text(raw)
    assert "cve-2023-22526" not in out.lower()
    assert "ghsa-" not in out.lower() or "<vuln-id>" in out
