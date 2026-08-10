from pathlib import Path

from ..config import JOBS_DIR


def job_dir(job_id: int) -> Path:
    """任务工作区根目录。

    Benchmark 跑分：优先 overlay.workspace_root，其次 job→run 指针文件，
    落在 ``data/benchmark/runs/{run_id}/workspace``，与正常 ``data/jobs`` 隔离。
    """
    try:
        from .benchmark_context import get_overlay

        overlay = get_overlay()
        if overlay is not None and getattr(overlay, "workspace_root", None):
            path = Path(overlay.workspace_root)
            path.mkdir(parents=True, exist_ok=True)
            return path
    except Exception:  # noqa: BLE001
        pass

    bound = resolve_benchmark_job_workspace(job_id)
    if bound is not None:
        bound.mkdir(parents=True, exist_ok=True)
        return bound

    path = JOBS_DIR / str(job_id)
    path.mkdir(parents=True, exist_ok=True)
    return path


def job_live_log_path(job_id: int) -> Path:
    return job_dir(job_id) / "live.log"


def job_live_events_path(job_id: int) -> Path:
    return job_dir(job_id) / "live.events.jsonl"


def vuln_live_log_path(job_id: int, vuln_id: int) -> Path:
    return vuln_dir(job_id, vuln_id) / "live.log"


def vuln_live_events_path(job_id: int, vuln_id: int) -> Path:
    return vuln_dir(job_id, vuln_id) / "live.events.jsonl"


def discover_dir(job_id: int) -> Path:
    path = job_dir(job_id) / "discover"
    path.mkdir(parents=True, exist_ok=True)
    return path


def docs_dir(job_id: int) -> Path:
    """闭源任务用户上传的漏洞文档目录。"""
    path = job_dir(job_id) / "docs"
    path.mkdir(parents=True, exist_ok=True)
    return path


def vuln_dir(job_id: int, vuln_id: int) -> Path:
    path = job_dir(job_id) / "vulns" / str(vuln_id)
    path.mkdir(parents=True, exist_ok=True)
    return path


def docker_dir(job_id: int, vuln_id: int) -> Path:
    path = vuln_dir(job_id, vuln_id) / "docker"
    path.mkdir(parents=True, exist_ok=True)
    return path


def poc_dir(job_id: int, vuln_id: int) -> Path:
    path = vuln_dir(job_id, vuln_id) / "poc"
    path.mkdir(parents=True, exist_ok=True)
    return path


def tmp_dir(job_id: int, vuln_id: int) -> Path:
    """漏洞级临时目录：docker / poc 等阶段的 scratch 文件写这里，勿散落 poc/ 或 /tmp。"""
    path = vuln_dir(job_id, vuln_id) / "tmp"
    path.mkdir(parents=True, exist_ok=True)
    return path


def tools_builder_dir(job_id: int, vuln_id: int) -> Path:
    """Tools Builder 阶段工作区（decision.json / input.json），不污染正式产物。"""
    path = vuln_dir(job_id, vuln_id) / "tools_builder"
    path.mkdir(parents=True, exist_ok=True)
    return path


def ai_tools_dir() -> Path:
    """AI 生成的宿主工具根目录：data/tools/（与仓库 tools/ 人工区隔离）。"""
    from ..config import DATA_DIR

    path = DATA_DIR / "tools"
    path.mkdir(parents=True, exist_ok=True)
    return path


def ai_tools_catalog_path() -> Path:
    return ai_tools_dir() / "catalog.json"


def ai_tool_dir(tool_name: str) -> Path:
    """单个 AI 工具目录：data/tools/{tool_name}/。"""
    import re

    text = (tool_name or "").strip().lower()
    text = re.sub(r"[^a-z0-9_-]+", "-", text)
    text = re.sub(r"-{2,}", "-", text).strip("-_")
    if not text or not re.match(r"^[a-z][a-z0-9_-]{1,62}$", text):
        raise ValueError("tool_name 无效")
    if text in ("catalog", "_runner", "bin", "src"):
        raise ValueError("tool_name 保留名")
    path = ai_tools_dir() / text
    path.mkdir(parents=True, exist_ok=True)
    return path


def nuclei_dir(job_id: int, vuln_id: int) -> Path:
    path = vuln_dir(job_id, vuln_id) / "nuclei"
    path.mkdir(parents=True, exist_ok=True)
    return path


def exp_dir(job_id: int, vuln_id: int) -> Path:
    path = vuln_dir(job_id, vuln_id) / "exp"
    path.mkdir(parents=True, exist_ok=True)
    return path


def report_path(job_id: int, vuln_id: int) -> Path:
    return vuln_dir(job_id, vuln_id) / "report.md"


# conclude 收尾落盘的失败原因文档（接续/重跑时按路径引用；vuln completed 后删除）
FAILURE_REASON_NAME = "failure_reason.md"


def failure_reason_path(work: Path) -> Path:
    """阶段工作目录下的失败原因文档路径（docker/ 或 poc/）。"""
    return work / FAILURE_REASON_NAME


def clear_failure_reason(work: Path) -> bool:
    """删除阶段失败原因文档；存在且删除成功返回 True。"""
    path = failure_reason_path(work)
    if not path.is_file():
        return False
    try:
        path.unlink()
        return True
    except OSError:
        return False


def clear_vuln_failure_reasons(job_id: int, vuln_id: int) -> list[str]:
    """漏洞变为 completed 时清理 docker/poc 下的失败原因文档；返回已删相对名。"""
    removed: list[str] = []
    for label, work in (
        ("docker/" + FAILURE_REASON_NAME, docker_dir(job_id, vuln_id)),
        ("poc/" + FAILURE_REASON_NAME, poc_dir(job_id, vuln_id)),
    ):
        if clear_failure_reason(work):
            removed.append(label)
    return removed


def phase_log_path(base: Path, phase: str, run_id: int) -> Path:
    logs = base / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    return logs / f"{phase}_{run_id}.log"


def auto_dir() -> Path:
    """全局自动模式工作目录（跨任务漏洞列表）。"""
    from ..config import DATA_DIR

    path = DATA_DIR / "auto"
    path.mkdir(parents=True, exist_ok=True)
    return path


def auto_summary_path() -> Path:
    return auto_dir() / "summary.json"


def auto_live_log_path() -> Path:
    return auto_dir() / "live.log"


def auto_live_events_path() -> Path:
    return auto_dir() / "live.events.jsonl"


def custom_artifacts_dir() -> Path:
    """用户安装的自定义单文件产出模版：data/custom_artifacts/"""
    from ..config import DATA_DIR

    path = DATA_DIR / "custom_artifacts"
    path.mkdir(parents=True, exist_ok=True)
    return path


def custom_artifact_path(name: str) -> Path:
    return custom_artifacts_dir() / f"{name}.json"


def custom_output_dir(job_id: int, vuln_id: int, name: str) -> Path:
    """漏洞根下的自定义产出目录：{name}/"""
    path = vuln_dir(job_id, vuln_id) / name
    path.mkdir(parents=True, exist_ok=True)
    return path


def custom_output_file(job_id: int, vuln_id: int, name: str, ext: str) -> Path:
    return custom_output_dir(job_id, vuln_id, name) / f"{name}.{ext}"


# --- Reviewer ---

REVIEW_RESULT_NAME = "review_result.json"
REVIEW_FEEDBACK_NAME = "review_feedback.md"


def review_result_path(work: Path) -> Path:
    """poc 工作目录下的审核结论 JSON。"""
    return work / REVIEW_RESULT_NAME


def review_feedback_path(work: Path) -> Path:
    """审核打回理由（Worker 重跑时优先阅读）。"""
    return work / REVIEW_FEEDBACK_NAME


def clear_vuln_workdir(job_id: int, vuln_id: int) -> bool:
    """删除漏洞工作目录全部内容并重建空目录；返回重置前是否已存在。

    不触碰 data/memory/。用于「恢复初始状态」后完整重跑 docker + poc。
    """
    import shutil

    disk = vuln_dir(job_id, vuln_id)
    existed = disk.exists()
    if existed:
        shutil.rmtree(disk, ignore_errors=True)
    disk.mkdir(parents=True, exist_ok=True)
    return existed


def clear_review_artifacts(work: Path) -> list[str]:
    """审核通过后清理打回残留；返回已删相对名。"""
    removed: list[str] = []
    for name in (REVIEW_FEEDBACK_NAME,):
        path = work / name
        if path.is_file():
            try:
                path.unlink()
                removed.append(name)
            except OSError:
                pass
    return removed


# --- Memory（跨漏洞，按组件目录存 Markdown）---

def memory_dir() -> Path:
    """Docker 构建记忆根目录：data/memory/docker/（Benchmark overlay 时用 run 私有根）。"""
    from .benchmark_context import get_overlay

    overlay = get_overlay()
    if overlay is not None:
        path = overlay.memory_root / "docker"
        path.mkdir(parents=True, exist_ok=True)
        return path

    from ..config import DATA_DIR

    path = DATA_DIR / "memory" / "docker"
    path.mkdir(parents=True, exist_ok=True)
    return path


def memory_component_dir(component_slug: str) -> Path:
    path = memory_dir() / (component_slug or "unknown")
    path.mkdir(parents=True, exist_ok=True)
    return path


def poc_memory_dir() -> Path:
    """PoC 复现记忆根目录：data/memory/poc/（Benchmark overlay 时用 run 私有根）。"""
    from .benchmark_context import get_overlay

    overlay = get_overlay()
    if overlay is not None:
        path = overlay.memory_root / "poc"
        path.mkdir(parents=True, exist_ok=True)
        return path

    from ..config import DATA_DIR

    path = DATA_DIR / "memory" / "poc"
    path.mkdir(parents=True, exist_ok=True)
    return path


def poc_memory_component_dir(component_slug: str) -> Path:
    path = poc_memory_dir() / (component_slug or "unknown")
    path.mkdir(parents=True, exist_ok=True)
    return path


# --- Benchmark 跑分 ---

def benchmark_dir() -> Path:
    from ..config import DATA_DIR

    path = DATA_DIR / "benchmark"
    path.mkdir(parents=True, exist_ok=True)
    return path


def benchmark_suites_dir() -> Path:
    path = benchmark_dir() / "suites"
    path.mkdir(parents=True, exist_ok=True)
    return path


def benchmark_suite_path(suite_id: str) -> Path:
    return benchmark_suites_dir() / f"{suite_id}.json"


def benchmark_queue_path() -> Path:
    return benchmark_dir() / "queue.json"


def benchmark_runs_dir() -> Path:
    path = benchmark_dir() / "runs"
    path.mkdir(parents=True, exist_ok=True)
    return path


def benchmark_run_dir(run_id: str) -> Path:
    path = benchmark_runs_dir() / run_id
    path.mkdir(parents=True, exist_ok=True)
    return path


def benchmark_run_workspace(run_id: str) -> Path:
    """跑分产物工作区：``…/runs/{run_id}/workspace/vulns/{clone_id}/``。"""
    path = benchmark_run_dir(run_id) / "workspace"
    path.mkdir(parents=True, exist_ok=True)
    return path


def benchmark_job_pointer_path(job_id: int) -> Path:
    """``data/jobs/{job_id}.benchmark_run`` → run_id，供无 overlay 时解析工作区。"""
    JOBS_DIR.mkdir(parents=True, exist_ok=True)
    return JOBS_DIR / f"{job_id}.benchmark_run"


def resolve_benchmark_job_workspace(job_id: int) -> Path | None:
    pointer = benchmark_job_pointer_path(job_id)
    if not pointer.is_file():
        # 兼容：若曾建过指向 workspace 的符号链接
        link = JOBS_DIR / str(job_id)
        if link.is_symlink():
            try:
                return link.resolve()
            except OSError:
                return None
        return None
    try:
        run_id = pointer.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    if not run_id:
        return None
    return benchmark_run_workspace(run_id)


def bind_benchmark_job_workspace(job_id: int, run_id: str) -> Path:
    """把 ComponentJob 绑到跑分 workspace，并写指针（可选符号链接便于浏览）。"""
    ws = benchmark_run_workspace(run_id)
    pointer = benchmark_job_pointer_path(job_id)
    try:
        pointer.write_text(run_id, encoding="utf-8")
    except OSError:
        pass
    link = JOBS_DIR / str(job_id)
    if not link.exists() and not link.is_symlink():
        try:
            link.symlink_to(ws.resolve(), target_is_directory=True)
        except OSError:
            pass
    return ws


def benchmark_run_manifest_path(run_id: str) -> Path:
    return benchmark_run_dir(run_id) / "manifest.json"


def benchmark_run_summary_path(run_id: str) -> Path:
    return benchmark_run_dir(run_id) / "summary.json"


def benchmark_run_live_log_path(run_id: str) -> Path:
    return benchmark_run_dir(run_id) / "live.log"


def benchmark_run_live_events_path(run_id: str) -> Path:
    return benchmark_run_dir(run_id) / "live.events.jsonl"


def benchmark_run_memory_root(run_id: str) -> Path:
    path = benchmark_run_dir(run_id) / "memory"
    path.mkdir(parents=True, exist_ok=True)
    return path


def benchmark_run_results_dir(run_id: str) -> Path:
    path = benchmark_run_dir(run_id) / "results"
    path.mkdir(parents=True, exist_ok=True)
    return path


def benchmark_run_result_path(run_id: str, clone_vuln_id: int) -> Path:
    return benchmark_run_results_dir(run_id) / f"{clone_vuln_id}.json"


def benchmark_active_path() -> Path:
    """当前跑分状态（running / queue 进度），供 status API 读取。"""
    return benchmark_dir() / "active.json"


# --- 实验/基线指标 ---

def metrics_dir() -> Path:
    from ..config import DATA_DIR

    path = DATA_DIR / "metrics"
    path.mkdir(parents=True, exist_ok=True)
    return path


def metrics_events_path() -> Path:
    return metrics_dir() / "events.jsonl"
