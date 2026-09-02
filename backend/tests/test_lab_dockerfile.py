"""公开镜像靶场也必须落盘 Dockerfile。"""

from pathlib import Path

from app.services.lab_recreate import (
    dockerfile_from_refs,
    ensure_lab_dockerfile,
    find_lab_dockerfile,
    find_lab_start_script,
    is_host_local_image_ref,
)


def test_ensure_writes_from_stub(tmp_path: Path) -> None:
    path = ensure_lab_dockerfile(tmp_path, "javasec/weblogic-12.2.1.4:latest")
    assert path == tmp_path / "Dockerfile"
    assert path.read_text(encoding="utf-8") == "FROM javasec/weblogic-12.2.1.4:latest\n"


def test_ensure_reads_image_from_env_json(tmp_path: Path) -> None:
    (tmp_path / "env.json").write_text(
        '{"image": "vulhub/weblogic:12.2.1.3-2018"}',
        encoding="utf-8",
    )
    path = ensure_lab_dockerfile(tmp_path)
    assert path is not None
    assert path.read_text(encoding="utf-8") == "FROM vulhub/weblogic:12.2.1.3-2018\n"


def test_ensure_keeps_existing_build_dockerfile(tmp_path: Path) -> None:
    build = tmp_path / "build"
    build.mkdir()
    existing = build / "Dockerfile"
    existing.write_text("FROM scratch\nCOPY app /app\n", encoding="utf-8")
    path = ensure_lab_dockerfile(tmp_path, "ignored:tag")
    assert path == existing
    assert not (tmp_path / "Dockerfile").exists()
    assert existing.read_text(encoding="utf-8") == "FROM scratch\nCOPY app /app\n"


def test_ensure_skips_invalid_image(tmp_path: Path) -> None:
    assert ensure_lab_dockerfile(tmp_path, "bad\nFROM evil") is None
    assert find_lab_dockerfile(tmp_path) is None
    assert ensure_lab_dockerfile(tmp_path, "") is None


def test_find_lab_start_script(tmp_path: Path) -> None:
    assert find_lab_start_script(tmp_path) is None
    script = tmp_path / "start.sh"
    script.write_text("#!/usr/bin/env bash\n", encoding="utf-8")
    assert find_lab_start_script(tmp_path) == script
    script.unlink()
    build = tmp_path / "build"
    build.mkdir()
    nested = build / "start.sh"
    nested.write_text("#!/usr/bin/env bash\n", encoding="utf-8")
    assert find_lab_start_script(tmp_path) == nested


def test_is_host_local_image_ref() -> None:
    assert is_host_local_image_ref("autopoc-ghsa-ggpf-24jw-3fcw:latest")
    assert is_host_local_image_ref("autopoc/cve-2024-1:latest")
    assert not is_host_local_image_ref("python:3.12")
    assert not is_host_local_image_ref("vulhub/php:8.1")
    assert not is_host_local_image_ref("ghcr.io/example/app:1")
    assert not is_host_local_image_ref("scratch")


def test_dockerfile_from_refs_skips_flags() -> None:
    text = (
        "FROM --platform=linux/amd64 python:3.12 AS base\n"
        "FROM autopoc-ghsa-ggpf-24jw-3fcw:latest\n"
    )
    assert dockerfile_from_refs(text) == [
        "python:3.12",
        "autopoc-ghsa-ggpf-24jw-3fcw:latest",
    ]


def test_ensure_skips_local_autopoc_tag(tmp_path: Path) -> None:
    assert ensure_lab_dockerfile(tmp_path, "autopoc-ghsa-ggpf-24jw-3fcw:latest") is None
    assert not (tmp_path / "Dockerfile").exists()


def test_missing_unpullable_from_local_tag(monkeypatch) -> None:
    from app.services import lab_recreate

    monkeypatch.setattr(lab_recreate, "_image_exists_locally", lambda _ref: False)
    text = "FROM autopoc-ghsa-ggpf-24jw-3fcw:latest\nCOPY build/entrypoint.py /app/e.py\n"
    missing = lab_recreate.missing_unpullable_from_refs(text)
    assert missing == ["autopoc-ghsa-ggpf-24jw-3fcw:latest"]
