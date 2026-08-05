"""自动模式：进行中漏洞不得再被抢跑；已有靶场应复用而非重跑 docker。"""

from pathlib import Path

from app.services.pipeline.auto import (
    AUTO_BUSY_STATUSES,
    docker_has_real_outputs,
    docker_lab_reusable,
)


def test_auto_busy_statuses_cover_race_case() -> None:
    # 回归：poc 写到一半时自动模式不得因 status!=docker_ready 而重开 docker
    assert "poc_running" in AUTO_BUSY_STATUSES
    assert "docker_building" in AUTO_BUSY_STATUSES
    assert "pending_review" in AUTO_BUSY_STATUSES
    assert "docker_ready" not in AUTO_BUSY_STATUSES
    assert "discovered" not in AUTO_BUSY_STATUSES
    assert "review_rejected" not in AUTO_BUSY_STATUSES


def test_docker_lab_reusable_accepted_env(tmp_path: Path) -> None:
    (tmp_path / "env.json").write_text(
        '{"accepted": true, "image": "autopoc-x:1", "container_name": "autopoc-x"}',
        encoding="utf-8",
    )
    assert docker_lab_reusable(tmp_path) is True


def test_docker_lab_reusable_rejected(tmp_path: Path) -> None:
    (tmp_path / "env.json").write_text('{"accepted": false}', encoding="utf-8")
    (tmp_path / "build").mkdir()
    (tmp_path / "build" / "Dockerfile").write_text("FROM scratch\n", encoding="utf-8")
    assert docker_lab_reusable(tmp_path, image="x", container_name="y") is False


def test_docker_lab_reusable_build_and_name(tmp_path: Path) -> None:
    (tmp_path / "build").mkdir()
    (tmp_path / "build" / "Dockerfile").write_text("FROM scratch\n", encoding="utf-8")
    assert docker_lab_reusable(tmp_path, container_name="autopoc-x") is True
    assert docker_lab_reusable(tmp_path) is False


def test_docker_has_real_outputs_empty(tmp_path: Path) -> None:
    assert docker_has_real_outputs(tmp_path) is False
    (tmp_path / "failure_reason.md").write_text("仅失败记录", encoding="utf-8")
    assert docker_has_real_outputs(tmp_path) is False


def test_docker_has_real_outputs_env_or_dockerfile(tmp_path: Path) -> None:
    (tmp_path / "env.json").write_text('{"accepted": false}', encoding="utf-8")
    assert docker_has_real_outputs(tmp_path) is True
    empty = tmp_path / "empty"
    empty.mkdir()
    (empty / "build").mkdir()
    (empty / "build" / "Dockerfile").write_text("FROM scratch\n", encoding="utf-8")
    assert docker_has_real_outputs(empty) is True
