from pathlib import Path

from ..config import JOBS_DIR


def job_dir(job_id: int) -> Path:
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
