from __future__ import annotations

import json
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
from .codex_runner import codex_runner, extract_json_objects, load_prompt
from .docker_service import build_target_url, docker_service


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class PipelineManager:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._threads: dict[str, threading.Thread] = {}
        self._sem: threading.Semaphore | None = None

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
        t = threading.Thread(target=self._run_job, args=(job_id,), daemon=True, name=key)
        with self._lock:
            self._threads[key] = t
        t.start()

    def rerun_job_discover(self, job_id: int) -> None:
        key = f"job-discover:{job_id}:{utcnow().timestamp()}"
        t = threading.Thread(
            target=self._run_discover_and_continue, args=(job_id,), daemon=True, name=key
        )
        with self._lock:
            self._threads[key] = t
        t.start()

    def rerun_vuln_phase(self, vuln_id: int, phase: str) -> None:
        key = f"vuln:{vuln_id}:{phase}:{utcnow().timestamp()}"
        t = threading.Thread(
            target=self._run_vuln_phase, args=(vuln_id, phase), daemon=True, name=key
        )
        with self._lock:
            self._threads[key] = t
        t.start()

    def _run_job(self, job_id: int) -> None:
        self._run_discover_and_continue(job_id)

    def _run_discover_and_continue(self, job_id: int) -> None:
        with SessionLocal() as db:
            job = db.get(ComponentJob, job_id)
            if not job:
                return
            job.status = "discovering"
            job.error = None
            db.commit()

        ok = self._phase_discover(job_id)
        if not ok:
            return

        with SessionLocal() as db:
            job = db.get(ComponentJob, job_id)
            if not job:
                return
            vulns = (
                db.query(Vulnerability)
                .filter(Vulnerability.job_id == job_id)
                .order_by(Vulnerability.id.asc())
                .all()
            )
            vuln_ids = [v.id for v in vulns]
            job.status = "processing"
            db.commit()

        for vid in vuln_ids:
            self._run_vuln_phase(vid, "docker")
            self._run_vuln_phase(vid, "poc")

        with SessionLocal() as db:
            job = db.get(ComponentJob, job_id)
            if not job:
                return
            vulns = db.query(Vulnerability).filter(Vulnerability.job_id == job_id).all()
            if any(v.status == "failed" for v in vulns):
                job.status = "completed_with_errors"
            else:
                job.status = "completed"
            db.commit()

    def _run_vuln_phase(self, vuln_id: int, phase: str) -> None:
        with SessionLocal() as db:
            sem = self._semaphore(db)
        with sem:
            if phase == "docker":
                self._phase_docker(vuln_id)
            elif phase == "poc":
                self._phase_poc(vuln_id)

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
        run.codex_session = session_id
        run.error = error
        run.finished_at = utcnow()
        db.commit()

    def _phase_discover(self, job_id: int) -> bool:
        with SessionLocal() as db:
            job = db.get(ComponentJob, job_id)
            if not job:
                return False
            work = paths.discover_dir(job_id)
            log = paths.phase_log_path(work, "discover", 0)
            run = self._create_phase_run(
                db, phase="discover", job_id=job_id, vulnerability_id=None, log_path=log
            )
            log = paths.phase_log_path(work, "discover", run.id)
            run.log_path = str(log)
            db.commit()

            input_path = work / "input.json"
            input_path.write_text(
                json.dumps({"component": job.component}, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )
            prompt = load_prompt("discover.md") + f"\n\nRead `{input_path.name}` for the component name.\n"

            result = codex_runner.run(
                prompt,
                cwd=work,
                timeout=settings.codex_timeout_discover,
                log_path=log,
            )

            out_file = work / "vulnerabilities.json"
            vulns_data: list[dict[str, Any]] = []
            if out_file.exists():
                try:
                    payload = json.loads(out_file.read_text(encoding="utf-8"))
                    vulns_data = payload.get("vulnerabilities") or []
                except json.JSONDecodeError:
                    pass
            if not vulns_data:
                for obj in extract_json_objects(result.stdout):
                    if "vulnerabilities" in obj:
                        vulns_data = obj["vulnerabilities"]
                        break

            if result.returncode != 0 and not vulns_data:
                job.status = "failed"
                job.error = f"discover failed (exit {result.returncode})"
                self._finish_phase_run(
                    db,
                    run,
                    status="failed",
                    exit_code=result.returncode,
                    session_id=result.session_id,
                    error=job.error,
                )
                return False

            # Replace previous discover results when re-running
            existing = db.query(Vulnerability).filter(Vulnerability.job_id == job_id).all()
            for v in existing:
                db.delete(v)
            db.commit()

            for item in vulns_data:
                db.add(
                    Vulnerability(
                        job_id=job_id,
                        identifier=str(item.get("identifier") or "UNKNOWN"),
                        title=str(item.get("title") or item.get("identifier") or "untitled"),
                        summary=item.get("summary"),
                        severity=item.get("severity"),
                        source_url=item.get("source_url"),
                        affected_versions=item.get("affected_versions"),
                        status="discovered",
                    )
                )
            db.commit()
            self._finish_phase_run(
                db,
                run,
                status="succeeded",
                exit_code=result.returncode,
                session_id=result.session_id,
            )
            return True

    def _phase_docker(self, vuln_id: int) -> bool:
        with SessionLocal() as db:
            vuln = (
                db.query(Vulnerability)
                .options(joinedload(Vulnerability.job))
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

            vuln.status = "docker_building"
            vuln.error = None
            db.commit()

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
            db.commit()

            (work / "vuln.json").write_text(
                json.dumps(
                    {
                        "id": vuln.id,
                        "identifier": vuln.identifier,
                        "title": vuln.title,
                        "summary": vuln.summary,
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

            prompt = load_prompt("docker.md") + "\n\nRead `vuln.json` and `limits.json`.\n"
            result = codex_runner.run(
                prompt,
                cwd=work,
                timeout=settings.codex_timeout_docker,
                log_path=log,
            )

            env_meta: dict[str, Any] = {}
            env_file = work / "env.json"
            if env_file.exists():
                try:
                    env_meta = json.loads(env_file.read_text(encoding="utf-8"))
                except json.JSONDecodeError:
                    env_meta = {}
            if not env_meta:
                for obj in extract_json_objects(result.stdout):
                    if "container_id" in obj or "image" in obj:
                        env_meta = obj
                        break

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

            accepted = bool(env_meta.get("accepted", bool(docker_env.container_id)))
            if accepted and docker_env.status == "running":
                vuln.status = "docker_ready"
                self._finish_phase_run(
                    db,
                    run,
                    status="succeeded",
                    exit_code=result.returncode,
                    session_id=result.session_id,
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
                session_id=result.session_id,
                error=vuln.error,
            )
            db.commit()
            return False

    def _phase_poc(self, vuln_id: int) -> bool:
        with SessionLocal() as db:
            vuln = (
                db.query(Vulnerability)
                .options(joinedload(Vulnerability.job), joinedload(Vulnerability.docker_env))
                .filter(Vulnerability.id == vuln_id)
                .first()
            )
            if not vuln:
                return False

            vuln.status = "poc_running"
            vuln.error = None
            db.commit()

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
            db.commit()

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

            prompt = (
                load_prompt("poc.md")
                + "\n\nRead `vuln.json` and `env.json`."
                + f"\nWrite report to `{report}` and nuclei templates under `{nuclei}`.\n"
            )
            result = codex_runner.run(
                prompt,
                cwd=work,
                timeout=settings.codex_timeout_poc,
                log_path=log,
            )

            result_meta: dict[str, Any] = {}
            result_file = work / "result.json"
            if result_file.exists():
                try:
                    result_meta = json.loads(result_file.read_text(encoding="utf-8"))
                except json.JSONDecodeError:
                    result_meta = {}
            if not result_meta:
                for obj in extract_json_objects(result.stdout):
                    if "reproduction_result" in obj:
                        result_meta = obj
                        break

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

            has_artifacts = report.exists() or any(work.iterdir()) or any(nuclei.glob("*.y*ml"))
            if result.returncode == 0 or has_artifacts:
                vuln.status = "completed"
                self._finish_phase_run(
                    db,
                    run,
                    status="succeeded" if result.returncode == 0 else "succeeded_with_warnings",
                    exit_code=result.returncode,
                    session_id=result.session_id,
                )
                db.commit()
                return True

            vuln.status = "failed"
            vuln.error = result_meta.get("notes") or f"poc phase failed (exit {result.returncode})"
            self._finish_phase_run(
                db,
                run,
                status="failed",
                exit_code=result.returncode,
                session_id=result.session_id,
                error=vuln.error,
            )
            db.commit()
            return False


pipeline_manager = PipelineManager()
