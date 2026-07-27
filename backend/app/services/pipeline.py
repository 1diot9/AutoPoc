from __future__ import annotations

import json
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session, joinedload

from ..config import settings
from ..models import (
    AppSettings,
    Artifact,
    ComponentJob,
    DockerEnv,
    PhaseRun,
    SessionLocal,
    Vulnerability,
)
from . import paths
from .codex_runner import CodexResult, codex_runner, extract_json_objects, load_prompt
from .crawler_service import SEVERITY_ORDER, crawl_vulnerabilities, write_vulnerabilities_json
from .docker_service import build_target_url, docker_service
from .live_log import live_log


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


_CVE_RE = re.compile(r"^CVE-(\d{4})-(\d+)$", re.IGNORECASE)


def cve_freshness_key(identifier: str) -> tuple[int, int, int, str]:
    """
    CVE 越新越靠前：先比年份，再比序号（均为降序）。
    非 CVE 排在同严重度 CVE 之后，再按 identifier 降序。
    """
    m = _CVE_RE.match((identifier or "").strip())
    if m:
        return (0, -int(m.group(1)), -int(m.group(2)), identifier.upper())
    return (1, 0, 0, (identifier or "").upper())


def vuln_auto_sort_key(vuln: Vulnerability) -> tuple:
    """自动模式排队：严重度优先，其次 CVE 新鲜度。"""
    sev = SEVERITY_ORDER.get((vuln.severity or "low").lower(), 9)
    return (sev, cve_freshness_key(vuln.identifier))


_POC_SETUP_NAMES = frozenset({"vuln.json", "env.json", "result.json", "logs", "__pycache__"})


def _is_poc_noise(path: Path) -> bool:
    """pipeline / codex 内部文件，不算 PoC 制品（含 .codex_last_message_*）。"""
    name = path.name
    if name in _POC_SETUP_NAMES:
        return True
    if name.startswith("."):
        return True
    if name.startswith("__") and name.endswith("__"):
        return True
    return False


def _load_json_file(path: Path) -> dict[str, Any] | None:
    if not path.exists() or path.stat().st_size <= 0:
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return None
    return data if isinstance(data, dict) else None


def _first_json_from_result(result: CodexResult, *required_keys: str) -> dict[str, Any]:
    """优先读 -o last_message / agent 正文，再扫 JSONL stdout。"""
    for text in (result.parse_text, result.stdout):
        if not text:
            continue
        for obj in extract_json_objects(text):
            if not required_keys or any(k in obj for k in required_keys):
                return obj
    return {}


def _poc_has_real_outputs(work: Path, report: Path, nuclei: Path) -> bool:
    """判断是否产出了真正的 POC 制品（排除预置文件与 .codex_* 等内部噪声）。"""
    if report.exists() and report.stat().st_size > 0:
        return True
    if any(nuclei.glob("*.y*ml")):
        return True
    result_file = work / "result.json"
    if result_file.exists() and result_file.stat().st_size > 0:
        return True
    if not work.exists():
        return False
    for p in work.iterdir():
        if _is_poc_noise(p):
            continue
        if p.is_file() and p.stat().st_size > 0:
            return True
        if p.is_dir() and any(
            x.is_file() and not _is_poc_noise(x)
            for x in p.rglob("*")
            if not any(part.startswith(".") for part in x.relative_to(p).parts)
        ):
            return True
    return False


class PipelineManager:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._threads: dict[str, threading.Thread] = {}
        self._sem: threading.Semaphore | None = None
        self._auto_stop = threading.Event()

    def _get_limits(self, db: Session) -> AppSettings:
        row = db.query(AppSettings).first()
        assert row is not None
        return row

    def _semaphore(self, db: Session) -> threading.Semaphore:
        limits = self._get_limits(db)
        with self._lock:
            if self._sem is None:
                self._sem = threading.Semaphore(max(1, limits.max_concurrent_vuln_phases))
            return self._sem

    def refresh_semaphore(self, max_concurrent: int) -> None:
        with self._lock:
            self._sem = threading.Semaphore(max(1, max_concurrent))

    def start_job(self, job_id: int) -> None:
        key = f"job:{job_id}"
        t = threading.Thread(target=self._run_discover_only, args=(job_id,), daemon=True, name=key)
        with self._lock:
            self._threads[key] = t
        t.start()

    def rerun_job_discover(self, job_id: int, *, resume: bool | None = None) -> None:
        key = f"job-discover:{job_id}:{utcnow().timestamp()}"
        t = threading.Thread(
            target=self._run_discover_only,
            args=(job_id, resume),
            daemon=True,
            name=key,
        )
        with self._lock:
            self._threads[key] = t
        t.start()

    def start_auto_pipeline(self) -> bool:
        """对全局漏洞列表启动自动 docker/poc。若已在跑则返回 False。"""
        key = "global-auto"
        with self._lock:
            existing = self._threads.get(key)
            if existing is not None and existing.is_alive():
                return False
            self._auto_stop.clear()
            t = threading.Thread(
                target=self._run_auto_pipeline,
                daemon=True,
                name=key,
            )
            self._threads[key] = t
        t.start()
        return True

    def stop_auto_pipeline(self) -> bool:
        """立即停止全局自动模式：设停止标志并杀掉当前 Codex 进程。"""
        if not self.is_auto_running() and not self._auto_stop.is_set():
            return False
        self._auto_stop.set()
        killed = codex_runner.cancel_active()
        summary = self.get_auto_summary() or {}
        summary["running"] = True
        summary["stopping"] = True
        self._persist_auto_summary(summary)
        live_log.append_auto(
            f"收到停止请求，正在中止当前任务"
            + (f"（已终止 {killed} 个 Codex 进程）" if killed else ""),
            source="system",
        )
        return True

    def is_auto_running(self) -> bool:
        key = "global-auto"
        with self._lock:
            t = self._threads.get(key)
            return t is not None and t.is_alive()

    def is_auto_stopping(self) -> bool:
        return self.is_auto_running() and self._auto_stop.is_set()

    def get_auto_summary(self) -> dict[str, Any] | None:
        path = paths.auto_summary_path()
        if not path.exists():
            return None
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        return data if isinstance(data, dict) else None

    def rerun_vuln_phase(
        self, vuln_id: int, phase: str, *, resume: bool | None = None
    ) -> None:
        key = f"vuln:{vuln_id}:{phase}:{utcnow().timestamp()}"
        t = threading.Thread(
            target=self._run_vuln_phase,
            args=(vuln_id, phase, resume),
            daemon=True,
            name=key,
        )
        with self._lock:
            self._threads[key] = t
        t.start()

    def find_discover_session(
        self,
        *,
        job_id: int,
        phase_runs: list[PhaseRun] | None = None,
    ) -> str | None:
        """查找可接续的 discover Codex session：优先 phase_runs，其次 live.events。"""
        runs = [
            r
            for r in (phase_runs or [])
            if r.phase == "discover" and r.codex_session
        ]
        if runs:
            runs.sort(key=lambda r: r.id, reverse=True)
            return runs[0].codex_session
        return live_log.find_latest_thread_id(job_id, phase_prefix="discover")

    def find_poc_session(
        self,
        *,
        job_id: int,
        vuln_id: int,
        phase_runs: list[PhaseRun] | None = None,
    ) -> str | None:
        """查找可接续的 POC Codex session：优先 phase_runs，其次 live.events。"""
        runs = [
            r
            for r in (phase_runs or [])
            if r.phase == "poc" and r.codex_session
        ]
        if runs:
            runs.sort(key=lambda r: r.id, reverse=True)
            return runs[0].codex_session
        return live_log.find_latest_thread_id(job_id, vuln_id, phase_prefix="poc:")

    def find_docker_session(
        self,
        *,
        job_id: int,
        vuln_id: int,
        phase_runs: list[PhaseRun] | None = None,
    ) -> str | None:
        """查找可接续的 Docker Codex session：优先 phase_runs，其次 live.events。"""
        runs = [
            r
            for r in (phase_runs or [])
            if r.phase == "docker" and r.codex_session
        ]
        if runs:
            runs.sort(key=lambda r: r.id, reverse=True)
            return runs[0].codex_session
        return live_log.find_latest_thread_id(job_id, vuln_id, phase_prefix="docker:")

    def _run_discover_only(self, job_id: int, resume: bool | None = None) -> None:
        """新建/重跑任务只收集漏洞；docker / poc 由全局自动模式或手动触发。"""
        with SessionLocal() as db:
            job = db.get(ComponentJob, job_id)
            if not job:
                return
            job.status = "discovering"
            job.error = None
            db.commit()
            mode_label = "爬虫" if job.mode == "crawler" else "自然语言"
            live_log.append(job_id, f"进入 discover 阶段（{mode_label}）", source="pipeline")

        ok = self._phase_discover(job_id, resume=resume)
        if not ok:
            return

        with SessionLocal() as db:
            job = db.get(ComponentJob, job_id)
            if not job:
                return
            vuln_count = (
                db.query(Vulnerability).filter(Vulnerability.job_id == job_id).count()
            )
            job.status = "completed"
            db.commit()
            live_log.append(
                job_id,
                f"discover 完成，已建档 {vuln_count} 条漏洞"
                "（可在漏洞目录启动全局自动模式，或手动触发 docker / poc）",
                source="pipeline",
            )

    def _run_vuln_phase(
        self, vuln_id: int, phase: str, resume: bool | None = None
    ) -> None:
        with SessionLocal() as db:
            sem = self._semaphore(db)
        with sem:
            if phase == "docker":
                self._phase_docker(vuln_id, resume=resume)
            elif phase == "poc":
                self._phase_poc(vuln_id, resume=resume)

    def _persist_auto_summary(self, summary: dict[str, Any]) -> None:
        text = json.dumps(summary, ensure_ascii=False, indent=2)
        try:
            paths.auto_summary_path().write_text(text, encoding="utf-8")
        except OSError:
            pass

    def _auto_log(self, message: str, *, job_id: int | None = None, vuln_id: int | None = None) -> None:
        live_log.append_auto(message, source="pipeline")
        if job_id is not None and vuln_id is not None:
            live_log.append_vuln(job_id, vuln_id, message, source="pipeline")
        elif job_id is not None:
            live_log.append(job_id, message, source="pipeline")

    def _vuln_container_running(self, vuln: Vulnerability) -> bool:
        env = vuln.docker_env
        if not env or not env.container_id:
            return False
        try:
            return docker_service.container_status(env.container_id) == "running"
        except Exception:  # noqa: BLE001
            return False

    def _stop_vuln_container(self, job_id: int, vuln_id: int) -> dict[str, Any] | None:
        """自动模式完成后关闭该漏洞容器，释放槽位。"""
        with SessionLocal() as db:
            vuln = (
                db.query(Vulnerability)
                .options(joinedload(Vulnerability.docker_env))
                .filter(Vulnerability.id == vuln_id)
                .first()
            )
            if not vuln or not vuln.docker_env or not vuln.docker_env.container_id:
                return None
            env = vuln.docker_env
            cid = env.container_id
            name = env.container_name
            ident = vuln.identifier
            try:
                status = docker_service.stop(cid)
                env.status = status
                db.commit()
                self._auto_log(
                    f"已停止容器 {name or cid[:12]}（{ident}）",
                    job_id=job_id,
                    vuln_id=vuln_id,
                )
                return {
                    "vuln_id": vuln_id,
                    "identifier": ident,
                    "container_id": cid,
                    "container_name": name,
                    "status": status,
                }
            except Exception as exc:  # noqa: BLE001
                self._auto_log(
                    f"停止容器失败 {ident}: {exc}",
                    job_id=job_id,
                    vuln_id=vuln_id,
                )
                return {
                    "vuln_id": vuln_id,
                    "identifier": ident,
                    "container_id": cid,
                    "container_name": name,
                    "status": "error",
                    "error": str(exc),
                }

    def _run_phase_with_retries(
        self,
        job_id: int,
        vuln_id: int,
        phase: str,
        *,
        max_resumes: int,
        identifier: str,
    ) -> tuple[bool, int]:
        """
        首次自动接续（有 session 则续）；失败后最多强制接续 max_resumes 次。
        返回 (是否成功, 总尝试次数)。
        """
        with SessionLocal() as db:
            sem = self._semaphore(db)

        attempts = 0
        for resume_idx in range(0, 1 + max_resumes):
            if self._auto_stop.is_set():
                return False, attempts
            attempts += 1
            resume: bool | None = True if resume_idx > 0 else None
            label = "接续" if resume else "首次"
            self._auto_log(
                f"{identifier} {phase} {label}"
                + (f"（第 {resume_idx}/{max_resumes} 次接续）" if resume else ""),
                job_id=job_id,
                vuln_id=vuln_id,
            )
            with sem:
                if phase == "docker":
                    ok = self._phase_docker(
                        vuln_id, resume=resume, cancel_event=self._auto_stop
                    )
                else:
                    ok = self._phase_poc(
                        vuln_id, resume=resume, cancel_event=self._auto_stop
                    )
            if ok:
                return True, attempts
            if self._auto_stop.is_set():
                return False, attempts

            if resume_idx >= max_resumes:
                break
            self._auto_log(
                f"{identifier} {phase} 失败，准备接续 ({resume_idx + 1}/{max_resumes})",
                job_id=job_id,
                vuln_id=vuln_id,
            )

        return False, attempts

    def _run_auto_pipeline(self) -> None:
        """全局漏洞列表：按严重度 → CVE 新鲜度排队，逐个 docker + poc。"""
        max_resumes = max(0, int(settings.auto_max_resumes))
        live_log.clear_auto_log()

        # 保留历史已完成记录，本轮继续追加
        prev = self.get_auto_summary() or {}
        completed: dict[str, dict[str, bool]] = {}
        for key, val in (prev.get("completed") or {}).items():
            if isinstance(val, dict):
                completed[str(key)] = {
                    "docker": bool(val.get("docker")),
                    "poc": bool(val.get("poc")),
                }

        with SessionLocal() as db:
            vulns = (
                db.query(Vulnerability)
                .options(
                    joinedload(Vulnerability.docker_env),
                    joinedload(Vulnerability.artifact),
                )
                .all()
            )
            pending = [v for v in vulns if v.status != "completed"]
            pending.sort(key=vuln_auto_sort_key)
            queue = [
                {
                    "vuln_id": v.id,
                    "job_id": v.job_id,
                    "identifier": v.identifier,
                    "severity": v.severity,
                    "status": v.status,
                }
                for v in pending
            ]

        def mark(identifier: str, *, docker: bool | None = None, poc: bool | None = None) -> None:
            entry = completed.setdefault(identifier, {"docker": False, "poc": False})
            if docker is not None:
                entry["docker"] = docker
            if poc is not None:
                entry["poc"] = poc

        def snapshot(
            *,
            running: bool,
            current: str | None = None,
            stopped: bool = False,
            stopping: bool = False,
        ) -> dict[str, Any]:
            return {
                "running": running,
                "stopped": stopped,
                "stopping": stopping,
                "current": current,
                "completed": completed,
            }

        summary = snapshot(running=True)
        self._persist_auto_summary(summary)

        self._auto_log(
            f"全局自动模式开始：排队 {len(queue)} 条（严重度优先，其次 CVE 新鲜度；"
            f"失败最多接续 {max_resumes} 次）"
        )
        for i, item in enumerate(queue, start=1):
            self._auto_log(
                f"  [{i}/{len(queue)}] {item['identifier']} "
                f"severity={item['severity'] or '?'} status={item['status']} "
                f"job=#{item['job_id']}"
            )

        aborted = False
        for item in queue:
            if self._auto_stop.is_set():
                aborted = True
                self._auto_log("已按请求停止，剩余漏洞未处理")
                break

            vuln_id = int(item["vuln_id"])
            job_id = int(item["job_id"])
            identifier = str(item["identifier"])
            summary = snapshot(running=True, current=identifier)
            self._persist_auto_summary(summary)

            with SessionLocal() as db:
                vuln = (
                    db.query(Vulnerability)
                    .options(
                        joinedload(Vulnerability.docker_env),
                        joinedload(Vulnerability.artifact),
                    )
                    .filter(Vulnerability.id == vuln_id)
                    .first()
                )
                if not vuln:
                    continue
                if vuln.status == "completed":
                    mark(identifier, docker=True, poc=True)
                    self._persist_auto_summary(snapshot(running=True, current=identifier))
                    self._auto_log(f"跳过已完成 {identifier}", job_id=job_id, vuln_id=vuln_id)
                    continue
                docker_ok = self._vuln_container_running(vuln) or vuln.status == "docker_ready"

            self._auto_log(f"处理 {identifier}", job_id=job_id, vuln_id=vuln_id)

            if not docker_ok:
                docker_ok, _ = self._run_phase_with_retries(
                    job_id,
                    vuln_id,
                    "docker",
                    max_resumes=max_resumes,
                    identifier=identifier,
                )
                if self._auto_stop.is_set() and not docker_ok:
                    aborted = True
                    break
                if docker_ok:
                    mark(identifier, docker=True)
                    self._persist_auto_summary(snapshot(running=True, current=identifier))
                else:
                    with SessionLocal() as db:
                        vuln = db.get(Vulnerability, vuln_id)
                        if vuln:
                            vuln.status = "skipped"
                            vuln.error = (
                                f"自动模式：docker 失败，已接续 {max_resumes} 次后跳过"
                                + (f"；原错误：{vuln.error}" if vuln.error else "")
                            )
                            db.commit()
                    self._stop_vuln_container(job_id, vuln_id)
                    continue
            else:
                self._auto_log(
                    f"{identifier} 靶场已就绪，跳过 docker 构建",
                    job_id=job_id,
                    vuln_id=vuln_id,
                )
                mark(identifier, docker=True)
                self._persist_auto_summary(snapshot(running=True, current=identifier))

            poc_ok, _ = self._run_phase_with_retries(
                job_id,
                vuln_id,
                "poc",
                max_resumes=max_resumes,
                identifier=identifier,
            )
            if self._auto_stop.is_set() and not poc_ok:
                aborted = True
                self._stop_vuln_container(job_id, vuln_id)
                break

            if poc_ok:
                mark(identifier, poc=True)
                self._persist_auto_summary(snapshot(running=True, current=identifier))
            else:
                with SessionLocal() as db:
                    vuln = db.get(Vulnerability, vuln_id)
                    if vuln:
                        vuln.status = "skipped"
                        vuln.error = (
                            f"自动模式：poc 失败，已接续 {max_resumes} 次后跳过"
                            + (f"；原错误：{vuln.error}" if vuln.error else "")
                        )
                        db.commit()

            self._stop_vuln_container(job_id, vuln_id)

        summary = snapshot(running=False, stopped=aborted, stopping=False)
        self._persist_auto_summary(summary)
        done_docker = sum(1 for v in completed.values() if v.get("docker"))
        done_poc = sum(1 for v in completed.values() if v.get("poc"))
        self._auto_log(
            ("全局自动模式已停止：" if aborted else "全局自动模式结束：")
            + f"完成 docker {done_docker}，完成 poc {done_poc}"
        )

    def _create_phase_run(
        self,
        db: Session,
        *,
        phase: str,
        job_id: int | None,
        vulnerability_id: int | None,
        log_path: Path,
    ) -> PhaseRun:
        run = PhaseRun(
            job_id=job_id,
            vulnerability_id=vulnerability_id,
            phase=phase,
            status="running",
            log_path=str(log_path),
            started_at=utcnow(),
        )
        db.add(run)
        db.commit()
        db.refresh(run)
        return run

    def _finish_phase_run(
        self,
        db: Session,
        run: PhaseRun,
        *,
        status: str,
        exit_code: int | None,
        session_id: str | None,
        error: str | None = None,
    ) -> None:
        run.status = status
        run.exit_code = exit_code
        if session_id:
            run.codex_session = session_id
        run.error = error
        run.finished_at = utcnow()
        db.commit()

    def _close_stale_discover_runs(
        self, db: Session, job: ComponentJob, salvage_session: str | None
    ) -> None:
        stale = (
            db.query(PhaseRun)
            .filter(
                PhaseRun.job_id == job.id,
                PhaseRun.phase == "discover",
                PhaseRun.status == "running",
            )
            .all()
        )
        for old in stale:
            if salvage_session and not old.codex_session:
                old.codex_session = salvage_session
            old.status = "interrupted"
            old.error = old.error or "阶段中断"
            old.finished_at = utcnow()
        if stale:
            db.commit()

    def _phase_discover(self, job_id: int, resume: bool | None = None) -> bool:
        with SessionLocal() as db:
            job = (
                db.query(ComponentJob)
                .options(joinedload(ComponentJob.phase_runs))
                .filter(ComponentJob.id == job_id)
                .first()
            )
            if not job:
                return False
            if job.mode == "crawler":
                return self._phase_discover_crawler(db, job)
            return self._phase_discover_natural_language(db, job, resume=resume)

    def _phase_discover_crawler(self, db: Session, job: ComponentJob) -> bool:
        self._close_stale_discover_runs(db, job, None)
        work = paths.discover_dir(job.id)
        log = paths.phase_log_path(work, "discover", 0)
        run = self._create_phase_run(
            db, phase="discover", job_id=job.id, vulnerability_id=None, log_path=log
        )
        log = paths.phase_log_path(work, "discover", run.id)
        run.log_path = str(log)
        db.commit()

        keyword = (job.input_text or job.component).strip()
        try:
            vulns_data = crawl_vulnerabilities(job.id, keyword)
            write_vulnerabilities_json(work, vulns_data, job.component)
            log.write_text(
                f"crawler discovered {len(vulns_data)} vulnerabilities\n",
                encoding="utf-8",
            )
        except Exception as exc:  # noqa: BLE001
            job.status = "failed"
            job.error = f"crawler failed: {exc}"
            live_log.append(job.id, job.error, source="crawler")
            self._finish_phase_run(
                db,
                run,
                status="failed",
                exit_code=1,
                session_id=None,
                error=job.error,
            )
            return False

        return self._persist_discover_vulns(db, job, run, vulns_data, exit_code=0, session_id=None)

    def _phase_discover_natural_language(
        self, db: Session, job: ComponentJob, resume: bool | None = None
    ) -> bool:
        prior_session = self.find_discover_session(
            job_id=job.id,
            phase_runs=list(job.phase_runs or []),
        )
        use_resume = bool(prior_session) if resume is None else bool(resume)
        session_id = prior_session if use_resume else None
        if resume is True and not session_id:
            live_log.append(
                job.id,
                "请求接续但无可用 Codex session，改为全新检索",
                source="pipeline",
            )
            use_resume = False

        self._close_stale_discover_runs(db, job, prior_session)

        mode_label = "接续" if use_resume and session_id else "全新"
        live_log.append(
            job.id,
            f"开始 discover 阶段（{mode_label}）"
            + (f" session={session_id}" if session_id else ""),
            source="pipeline",
        )

        work = paths.discover_dir(job.id)
        log = paths.phase_log_path(work, "discover", 0)
        run = self._create_phase_run(
            db, phase="discover", job_id=job.id, vulnerability_id=None, log_path=log
        )
        log = paths.phase_log_path(work, "discover", run.id)
        run.log_path = str(log)
        if session_id:
            run.codex_session = session_id
        db.commit()
        run_id = run.id

        input_path = work / "input.json"
        input_path.write_text(
            json.dumps(
                {
                    "mode": job.mode,
                    "input": job.input_text or job.component,
                    "component": job.component,
                },
                indent=2,
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )

        if use_resume and session_id:
            prompt = (
                load_prompt("discover_resume.md")
                + f"\n\n## Input\nRead `{input_path.name}` if needed."
                + "\nContinue writing `vulnerabilities.json`.\n"
            )
            live_log.append(
                job.id, f"接续 Codex discover session={session_id}", source="codex"
            )
        else:
            prompt = (
                load_prompt("discover_nl.md")
                + f"\n\n## Input\nRead `{input_path.name}` "
                "(JSON already on disk; do not expect it inline).\n"
            )
            live_log.append(job.id, "启动 Codex 自然语言漏洞检索…", source="codex")

        conclude_prompt = (
            load_prompt("discover_conclude.md")
            + f"\n\n## Input\nSee `{input_path.name}` on disk if needed.\n"
        )

        def persist_session(sid: str) -> None:
            with SessionLocal() as sdb:
                prow = sdb.get(PhaseRun, run_id)
                if prow and not prow.codex_session:
                    prow.codex_session = sid
                    sdb.commit()

        out_file = work / "vulnerabilities.json"

        def needs_conclude(r: CodexResult) -> bool:
            if getattr(r, "loop_aborted", False):
                return True
            payload = _load_json_file(out_file)
            if payload is not None and "vulnerabilities" in payload:
                return False
            return bool(r.session_id) and (
                r.timed_out or r.returncode != 0 or payload is None
            )

        result = codex_runner.run(
            prompt,
            cwd=work,
            timeout=settings.codex_timeout_discover,
            log_path=log,
            session_id=session_id if use_resume else None,
            job_id=job.id,
            stream_label="discover",
            on_session=persist_session,
            conclude_prompt=conclude_prompt,
            conclude_timeout=settings.codex_timeout_conclude,
            needs_conclude=needs_conclude,
        )

        vulns_data: list[dict[str, Any]] = []
        payload = _load_json_file(out_file)
        if payload:
            vulns_data = payload.get("vulnerabilities") or []
        if not vulns_data:
            obj = _first_json_from_result(result, "vulnerabilities")
            vulns_data = obj.get("vulnerabilities") or []

        if result.returncode != 0 and not vulns_data:
            hint = result.stderr_tail()
            job.status = "failed"
            job.error = (
                f"discover failed (exit {result.returncode}"
                + ("; timed out" if result.timed_out else "")
                + ")"
                + (f"\n{hint}" if hint else "")
            )
            self._finish_phase_run(
                db,
                run,
                status="failed",
                exit_code=result.returncode,
                session_id=result.session_id or session_id,
                error=job.error,
            )
            return False

        return self._persist_discover_vulns(
            db,
            job,
            run,
            vulns_data,
            exit_code=result.returncode,
            session_id=result.session_id or session_id,
        )

    def _persist_discover_vulns(
        self,
        db: Session,
        job: ComponentJob,
        run: PhaseRun,
        vulns_data: list[dict[str, Any]],
        *,
        exit_code: int,
        session_id: str | None,
    ) -> bool:
        existing = db.query(Vulnerability).filter(Vulnerability.job_id == job.id).all()
        for v in existing:
            db.delete(v)
        db.commit()

        from ..vuln_types import resolve_vuln_type_and_severity

        for item in vulns_data:
            vtype, severity = resolve_vuln_type_and_severity(item if isinstance(item, dict) else {})
            db.add(
                Vulnerability(
                    job_id=job.id,
                    identifier=str(item.get("identifier") or "UNKNOWN"),
                    title=str(item.get("title") or item.get("identifier") or "untitled"),
                    summary=item.get("summary"),
                    vuln_type=vtype,
                    severity=severity,
                    source_url=item.get("source_url"),
                    affected_versions=item.get("affected_versions"),
                    status="discovered",
                )
            )
        db.commit()
        live_log.append(job.id, f"已建档 {len(vulns_data)} 条漏洞", source="pipeline")
        self._finish_phase_run(
            db,
            run,
            status="succeeded",
            exit_code=exit_code,
            session_id=session_id,
        )
        return True

    def _close_stale_phase_runs(
        self,
        db: Session,
        vuln: Vulnerability,
        phase: str,
        salvage_session: str | None,
    ) -> None:
        stale = (
            db.query(PhaseRun)
            .filter(
                PhaseRun.vulnerability_id == vuln.id,
                PhaseRun.phase == phase,
                PhaseRun.status == "running",
            )
            .all()
        )
        for old in stale:
            if salvage_session and not old.codex_session:
                old.codex_session = salvage_session
            old.status = "interrupted"
            old.error = old.error or "阶段中断"
            old.finished_at = utcnow()
        if stale:
            db.commit()

    def _phase_docker(
        self,
        vuln_id: int,
        resume: bool | None = None,
        cancel_event: threading.Event | None = None,
    ) -> bool:
        with SessionLocal() as db:
            vuln = (
                db.query(Vulnerability)
                .options(
                    joinedload(Vulnerability.job),
                    joinedload(Vulnerability.phase_runs),
                )
                .filter(Vulnerability.id == vuln_id)
                .first()
            )
            if not vuln:
                return False
            limits = self._get_limits(db)
            running, _ = docker_service.count_running()
            if running >= limits.max_containers:
                vuln.status = "failed"
                vuln.error = f"max containers reached ({limits.max_containers})"
                db.commit()
                return False

            prior_session = self.find_docker_session(
                job_id=vuln.job_id,
                vuln_id=vuln.id,
                phase_runs=list(vuln.phase_runs or []),
            )
            use_resume = bool(prior_session) if resume is None else bool(resume)
            session_id = prior_session if use_resume else None
            if resume is True and not session_id:
                live_log.append_vuln(
                    vuln.job_id,
                    vuln.id,
                    "请求接续但无可用 Codex session，改为全新构建",
                    source="pipeline",
                )
                use_resume = False

            self._close_stale_phase_runs(db, vuln, "docker", prior_session)

            vuln.status = "docker_building"
            vuln.error = None
            db.commit()
            mode_label = "接续" if use_resume and session_id else "全新"
            live_log.append_vuln(
                vuln.job_id,
                vuln.id,
                f"开始 docker 阶段（{mode_label}）"
                + (f" session={session_id}" if session_id else ""),
                source="pipeline",
            )

            work = paths.docker_dir(vuln.job_id, vuln.id)
            log = paths.phase_log_path(work, "docker", 0)
            run = self._create_phase_run(
                db,
                phase="docker",
                job_id=vuln.job_id,
                vulnerability_id=vuln.id,
                log_path=log,
            )
            log = paths.phase_log_path(work, "docker", run.id)
            run.log_path = str(log)
            if session_id:
                run.codex_session = session_id
            db.commit()
            run_id = run.id

            (work / "vuln.json").write_text(
                json.dumps(
                    {
                        "id": vuln.id,
                        "identifier": vuln.identifier,
                        "title": vuln.title,
                        "summary": vuln.summary,
                        "vuln_type": vuln.vuln_type,
                        "severity": vuln.severity,
                        "source_url": vuln.source_url,
                        "affected_versions": vuln.affected_versions,
                        "component": vuln.job.component,
                    },
                    indent=2,
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
            (work / "limits.json").write_text(
                json.dumps(
                    {
                        "memory": limits.default_container_memory,
                        "cpus": limits.default_container_cpus,
                        "max_containers": limits.max_containers,
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )

            if use_resume and session_id:
                prompt = (
                    load_prompt("docker_resume.md")
                    + "\n\n## Context files\nRead `vuln.json` and `limits.json` if needed.\n"
                )
                live_log.append_vuln(
                    vuln.job_id,
                    vuln.id,
                    f"接续 Codex Docker session={session_id}",
                    source="codex",
                )
            else:
                prompt = (
                    load_prompt("docker.md")
                    + "\n\n## Context files\nRead `vuln.json` and `limits.json` "
                    "(JSON already on disk; do not expect them inline).\n"
                )
                live_log.append_vuln(
                    vuln.job_id, vuln.id, "启动 Codex 构建 Docker", source="codex"
                )

            conclude_prompt = load_prompt("docker_conclude.md") + "\n"
            env_file = work / "env.json"

            def persist_session(sid: str) -> None:
                with SessionLocal() as sdb:
                    prow = sdb.get(PhaseRun, run_id)
                    if prow and not prow.codex_session:
                        prow.codex_session = sid
                        sdb.commit()

            def needs_conclude(r: CodexResult) -> bool:
                if getattr(r, "loop_aborted", False):
                    return True
                meta = _load_json_file(env_file)
                if meta and (meta.get("container_id") or meta.get("accepted") is False):
                    return False
                return bool(r.session_id) and (
                    r.timed_out or r.returncode != 0 or meta is None
                )

            result = codex_runner.run(
                prompt,
                cwd=work,
                timeout=settings.codex_timeout_docker,
                log_path=log,
                session_id=session_id if use_resume else None,
                job_id=vuln.job_id,
                vuln_id=vuln.id,
                stream_label=f"docker:{vuln.identifier}",
                on_session=persist_session,
                conclude_prompt=conclude_prompt,
                conclude_timeout=settings.codex_timeout_conclude,
                needs_conclude=needs_conclude,
                cancel_event=cancel_event,
            )

            if result.cancelled or (cancel_event is not None and cancel_event.is_set()):
                vuln.status = "failed"
                vuln.error = "已取消（自动模式停止）"
                self._finish_phase_run(
                    db,
                    run,
                    status="cancelled",
                    exit_code=result.returncode,
                    session_id=result.session_id or session_id,
                    error=vuln.error,
                )
                db.commit()
                return False

            env_meta: dict[str, Any] = _load_json_file(env_file) or {}
            if not env_meta:
                env_meta = _first_json_from_result(result, "container_id", "image", "accepted")

            docker_env = vuln.docker_env
            if docker_env is None:
                docker_env = DockerEnv(vulnerability_id=vuln.id)
                db.add(docker_env)

            docker_env.image = env_meta.get("image")
            docker_env.container_id = env_meta.get("container_id")
            docker_env.container_name = env_meta.get("container_name")
            docker_env.host_port = env_meta.get("host_port")
            docker_env.container_port = env_meta.get("container_port")
            docker_env.jdwp_host_port = env_meta.get("jdwp_host_port")
            docker_env.jdwp_container_port = env_meta.get("jdwp_container_port")
            docker_env.target_url = env_meta.get("target_url") or build_target_url(
                docker_env.host_port
            )
            docker_env.memory_limit = limits.default_container_memory
            docker_env.cpu_limit = limits.default_container_cpus
            docker_env.compose_or_run_notes = env_meta.get("notes")
            if docker_env.container_id:
                docker_env.status = docker_service.container_status(docker_env.container_id)
            else:
                docker_env.status = env_meta.get("status") or "absent"

            final_session = result.session_id or session_id
            accepted = bool(env_meta.get("accepted", bool(docker_env.container_id)))
            if accepted and docker_env.status == "running":
                vuln.status = "docker_ready"
                self._finish_phase_run(
                    db,
                    run,
                    status="succeeded",
                    exit_code=result.returncode,
                    session_id=final_session,
                )
                db.commit()
                return True

            vuln.status = "failed"
            vuln.error = env_meta.get("notes") or f"docker phase failed (exit {result.returncode})"
            self._finish_phase_run(
                db,
                run,
                status="failed",
                exit_code=result.returncode,
                session_id=final_session,
                error=vuln.error,
            )
            db.commit()
            return False

    def _close_stale_poc_runs(
        self, db: Session, vuln: Vulnerability, salvage_session: str | None
    ) -> None:
        self._close_stale_phase_runs(db, vuln, "poc", salvage_session)

    def _phase_poc(
        self,
        vuln_id: int,
        resume: bool | None = None,
        cancel_event: threading.Event | None = None,
    ) -> bool:
        with SessionLocal() as db:
            vuln = (
                db.query(Vulnerability)
                .options(
                    joinedload(Vulnerability.job),
                    joinedload(Vulnerability.docker_env),
                    joinedload(Vulnerability.phase_runs),
                    joinedload(Vulnerability.artifact),
                )
                .filter(Vulnerability.id == vuln_id)
                .first()
            )
            if not vuln:
                return False

            prior_session = self.find_poc_session(
                job_id=vuln.job_id,
                vuln_id=vuln.id,
                phase_runs=list(vuln.phase_runs or []),
            )
            use_resume = bool(prior_session) if resume is None else bool(resume)
            session_id = prior_session if use_resume else None
            if resume is True and not session_id:
                live_log.append_vuln(
                    vuln.job_id,
                    vuln.id,
                    "请求接续但无可用 Codex session，改为全新编写",
                    source="pipeline",
                )
                use_resume = False

            self._close_stale_poc_runs(db, vuln, prior_session)

            vuln.status = "poc_running"
            vuln.error = None
            db.commit()
            mode_label = "接续" if use_resume and session_id else "全新"
            live_log.append_vuln(
                vuln.job_id,
                vuln.id,
                f"开始 poc 阶段（{mode_label}）"
                + (f" session={session_id}" if session_id else ""),
                source="pipeline",
            )

            work = paths.poc_dir(vuln.job_id, vuln.id)
            nuclei = paths.nuclei_dir(vuln.job_id, vuln.id)
            report = paths.report_path(vuln.job_id, vuln.id)
            log = paths.phase_log_path(work, "poc", 0)
            run = self._create_phase_run(
                db,
                phase="poc",
                job_id=vuln.job_id,
                vulnerability_id=vuln.id,
                log_path=log,
            )
            log = paths.phase_log_path(work, "poc", run.id)
            run.log_path = str(log)
            if session_id:
                run.codex_session = session_id
            db.commit()
            run_id = run.id

            env_meta = {}
            if vuln.docker_env:
                env_meta = {
                    "image": vuln.docker_env.image,
                    "container_id": vuln.docker_env.container_id,
                    "container_name": vuln.docker_env.container_name,
                    "host_port": vuln.docker_env.host_port,
                    "container_port": vuln.docker_env.container_port,
                    "jdwp_host_port": vuln.docker_env.jdwp_host_port,
                    "jdwp_container_port": vuln.docker_env.jdwp_container_port,
                    "target_url": vuln.docker_env.target_url,
                    "status": vuln.docker_env.status,
                    "notes": vuln.docker_env.compose_or_run_notes,
                }
            (work / "vuln.json").write_text(
                json.dumps(
                    {
                        "id": vuln.id,
                        "identifier": vuln.identifier,
                        "title": vuln.title,
                        "summary": vuln.summary,
                        "vuln_type": vuln.vuln_type,
                        "severity": vuln.severity,
                        "source_url": vuln.source_url,
                        "affected_versions": vuln.affected_versions,
                        "component": vuln.job.component,
                    },
                    indent=2,
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
            (work / "env.json").write_text(
                json.dumps(env_meta, indent=2, ensure_ascii=False), encoding="utf-8"
            )

            if use_resume and session_id:
                prompt = (
                    load_prompt("poc_resume.md")
                    + "\n\n## Context files\nRead `vuln.json` and `env.json` if needed."
                    + f"\nContinue writing report to `{report}` and nuclei under `{nuclei}`.\n"
                )
                live_log.append_vuln(
                    vuln.job_id,
                    vuln.id,
                    f"接续 Codex POC session={session_id}",
                    source="codex",
                )
            else:
                prompt = (
                    load_prompt("poc.md")
                    + "\n\n## Context files\nRead `vuln.json` and `env.json` "
                    "(JSON already on disk; do not expect them inline)."
                    + f"\nWrite report to `{report}` and nuclei templates under `{nuclei}`.\n"
                )
                live_log.append_vuln(vuln.job_id, vuln.id, "启动 Codex POC", source="codex")

            conclude_prompt = (
                load_prompt("poc_conclude.md")
                + f"\n\nReport path hint: `{report}`; nuclei dir: `{nuclei}`.\n"
            )
            result_file = work / "result.json"

            def persist_session(sid: str) -> None:
                with SessionLocal() as sdb:
                    prow = sdb.get(PhaseRun, run_id)
                    if prow and not prow.codex_session:
                        prow.codex_session = sid
                        sdb.commit()

            def needs_conclude(r: CodexResult) -> bool:
                if getattr(r, "loop_aborted", False):
                    return True
                if _poc_has_real_outputs(work, report, nuclei):
                    return False
                meta = _load_json_file(result_file)
                if meta and meta.get("reproduction_result"):
                    return False
                return bool(r.session_id) and (
                    r.timed_out or r.returncode != 0 or meta is None
                )

            result = codex_runner.run(
                prompt,
                cwd=work,
                timeout=settings.codex_timeout_poc,
                log_path=log,
                session_id=session_id if use_resume else None,
                job_id=vuln.job_id,
                vuln_id=vuln.id,
                stream_label=f"poc:{vuln.identifier}",
                on_session=persist_session,
                conclude_prompt=conclude_prompt,
                conclude_timeout=settings.codex_timeout_conclude,
                needs_conclude=needs_conclude,
                cancel_event=cancel_event,
            )

            if result.cancelled or (cancel_event is not None and cancel_event.is_set()):
                vuln.status = "failed"
                vuln.error = "已取消（自动模式停止）"
                self._finish_phase_run(
                    db,
                    run,
                    status="cancelled",
                    exit_code=result.returncode,
                    session_id=result.session_id or session_id,
                    error=vuln.error,
                )
                db.commit()
                return False

            result_meta: dict[str, Any] = _load_json_file(result_file) or {}
            if not result_meta:
                result_meta = _first_json_from_result(result, "reproduction_result")

            artifact = vuln.artifact
            if artifact is None:
                artifact = Artifact(vulnerability_id=vuln.id)
                db.add(artifact)

            artifact.report_path = str(report) if report.exists() else result_meta.get("report_path")
            artifact.poc_path = str(work)
            artifact.nuclei_path = str(nuclei) if nuclei.exists() else result_meta.get("nuclei_path")
            artifact.reproduction_result = str(
                result_meta.get("reproduction_result") or "unknown"
            )
            artifact.nuclei_result = result_meta.get("nuclei_result")
            artifact.nuclei_output = result_meta.get("nuclei_output")
            artifact.notes = result_meta.get("notes")

            has_outputs = _poc_has_real_outputs(work, report, nuclei)
            stderr_hint = result.stderr_tail()
            # 仅认磁盘上的真实制品；聊天里抽到的 reproduction_result 不能单独算完成
            if result.returncode == 0 and has_outputs:
                vuln.status = "completed"
                self._finish_phase_run(
                    db,
                    run,
                    status="succeeded",
                    exit_code=result.returncode,
                    session_id=result.session_id or session_id,
                )
                db.commit()
                return True

            if result.returncode == 0 and not has_outputs:
                vuln.status = "failed"
                vuln.error = "poc 结束但未产出 report/PoC/result.json"
                self._finish_phase_run(
                    db,
                    run,
                    status="failed",
                    exit_code=result.returncode,
                    session_id=result.session_id or session_id,
                    error=vuln.error,
                )
                db.commit()
                return False

            if has_outputs:
                vuln.status = "completed"
                extra = f"[autopoc] exit={result.returncode}; kept partial artifacts"
                artifact.notes = f"{artifact.notes}\n{extra}" if artifact.notes else extra
                self._finish_phase_run(
                    db,
                    run,
                    status="succeeded_with_warnings",
                    exit_code=result.returncode,
                    session_id=result.session_id or session_id,
                )
                db.commit()
                return True

            vuln.status = "failed"
            vuln.error = (
                result_meta.get("notes")
                or stderr_hint
                or f"poc phase failed (exit {result.returncode})"
            )
            self._finish_phase_run(
                db,
                run,
                status="failed",
                exit_code=result.returncode,
                session_id=result.session_id or session_id,
                error=vuln.error,
            )
            db.commit()
            return False


pipeline_manager = PipelineManager()
