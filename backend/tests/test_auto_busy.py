"""自动模式：进行中漏洞不得再被抢跑；已有靶场应复用而非重跑 docker。"""

from pathlib import Path

from app.services.pipeline.auto import (
    AUTO_BUSY_STATUSES,
    _SKIP_POC_ARTIFACT_HEAL,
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
    assert "failed" in _SKIP_POC_ARTIFACT_HEAL
    assert "review_rejected" in _SKIP_POC_ARTIFACT_HEAL
    assert "skipped" in _SKIP_POC_ARTIFACT_HEAL


def test_docker_lab_reusable_accepted_env(tmp_path: Path) -> None:
    (tmp_path / "env.json").write_text(
        '{"accepted": true, "image": "autopoc-x:1", "container_name": "autopoc-x"}',
        encoding="utf-8",
    )
    assert docker_lab_reusable(tmp_path) is True


def test_docker_lab_reusable_rejects_from_autopoc(tmp_path: Path) -> None:
    (tmp_path / "env.json").write_text(
        '{"accepted": true, "image": "autopoc-x:1", "container_name": "autopoc-x",'
        ' "runtime": "python", "host_port": 1, "container_port": 80}',
        encoding="utf-8",
    )
    (tmp_path / "Dockerfile").write_text(
        "FROM autopoc-x:latest\nCOPY e.py /e.py\n",
        encoding="utf-8",
    )
    (tmp_path / "e.py").write_text("print(1)\n", encoding="utf-8")
    assert docker_lab_reusable(tmp_path) is False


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


def test_poc_memory_symlink_not_real_output(tmp_path: Path) -> None:
    """组件记忆 _memory 符号链接不应算作 PoC 真实产物。"""
    from app.services.pipeline.util import poc_has_poc_files, poc_has_real_outputs

    work = tmp_path / "poc"
    work.mkdir()
    (work / "env.json").write_text("{}", encoding="utf-8")
    (work / "vuln.json").write_text("{}", encoding="utf-8")
    mem = tmp_path / "component_memory"
    mem.mkdir()
    (mem / "reproduce.md").write_text("# tips\n", encoding="utf-8")
    (work / "_memory").symlink_to(mem)
    report = tmp_path / "report.md"
    nuclei = tmp_path / "nuclei"
    nuclei.mkdir()
    assert poc_has_poc_files(work) is False
    assert poc_has_real_outputs(work, report, nuclei) is False

    (work / "exploit.py").write_text("print(1)\n", encoding="utf-8")
    assert poc_has_poc_files(work) is True
    assert poc_has_real_outputs(work, report, nuclei) is True


def test_commentary_loop_failure_detection() -> None:
    from app.services.codex_runner import CodexResult
    from app.services.pipeline.util import (
        COMMENTARY_LOOP_EXIT_CODE,
        commentary_loop_error_text,
        is_commentary_loop_failure,
        phase_exit_code,
    )

    assert is_commentary_loop_failure(exit_code=125) is True
    assert is_commentary_loop_failure(exit_code=1, error="普通失败") is False
    assert is_commentary_loop_failure(
        error="commentary死循环（near-dup）；缺 report"
    ) is True
    r = CodexResult(
        returncode=0,
        stdout="",
        stderr="",
        session_id=None,
        loop_aborted=True,
        loop_reason="x",
    )
    assert phase_exit_code(r) == COMMENTARY_LOOP_EXIT_CODE
    assert "commentary死循环" in commentary_loop_error_text(r, base="缺产物")
