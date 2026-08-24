"""公开镜像靶场也必须落盘 Dockerfile。"""

from pathlib import Path

from app.services.lab_recreate import (
    ensure_lab_dockerfile,
    find_lab_dockerfile,
    find_lab_start_script,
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
