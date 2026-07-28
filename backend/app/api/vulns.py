import asyncio
import io
import json
import zipfile
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import FileResponse, PlainTextResponse, Response, StreamingResponse
from sqlalchemy.orm import Session, joinedload

from ..models import PhaseRun, SessionLocal, Vulnerability, get_db
from ..schemas import ArtifactContentOut, RerunRequest, VulnerabilityOut
from ..services.live_log import live_log
from ..services.pipeline import pipeline_manager

router = APIRouter(prefix="/api/vulns", tags=["vulns"])

ACTIVE_VULN_STATUSES = frozenset({"queued", "docker_building", "docker_ready", "poc_running"})

# PoC 展示/下载只保留脚本与配套 payload，排除 README/元数据（避免与 report 重复）
_POC_SCRIPT_EXTS = frozenset(
    {
        ".py",
        ".sh",
        ".bash",
        ".zsh",
        ".js",
        ".ts",
        ".mjs",
        ".cjs",
        ".rb",
        ".pl",
        ".php",
        ".go",
        ".rs",
        ".java",
        ".kt",
        ".c",
        ".cpp",
        ".cc",
        ".h",
        ".hpp",
        ".cs",
        ".ps1",
        ".lua",
        ".xml",
        ".sql",
        ".jsp",
        ".asp",
        ".aspx",
    }
)
_POC_SKIP_NAMES = frozenset({"result.json", "env.json", "vuln.json"})
_POC_SKIP_DIRS = frozenset({"logs", "__pycache__", ".git", "node_modules"})


def _is_poc_script(path: Path, root: Path) -> bool:
    if not path.is_file():
        return False
    rel_parts = path.relative_to(root).parts
    if any(part in _POC_SKIP_DIRS for part in rel_parts):
        return False
    if path.name in _POC_SKIP_NAMES or path.name.startswith("."):
        return False
    return path.suffix.lower() in _POC_SCRIPT_EXTS


def _list_poc_scripts(root: Path) -> list[Path]:
    return sorted(p for p in root.rglob("*") if _is_poc_script(p, root))


_EXP_EXTS = frozenset({".go", ".yml", ".yaml"})


def _is_exp_file(path: Path) -> bool:
    return path.is_file() and not path.name.startswith(".") and path.suffix.lower() in _EXP_EXTS


def _list_exp_files(root: Path) -> list[Path]:
    return sorted(p for p in root.iterdir() if _is_exp_file(p))


def _zip_files(files: list[tuple[str, Path]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for arcname, path in files:
            zf.write(path, arcname)
    return buf.getvalue()


def _vuln_out(row: Vulnerability) -> VulnerabilityOut:
    out = VulnerabilityOut.model_validate(row)
    phase_runs = list(row.phase_runs or [])
    out.docker_session = pipeline_manager.find_docker_session(
        job_id=row.job_id,
        vuln_id=row.id,
        phase_runs=phase_runs,
    )
    out.poc_session = pipeline_manager.find_poc_session(
        job_id=row.job_id,
        vuln_id=row.id,
        phase_runs=phase_runs,
    )
    return out


@router.get("", response_model=list[VulnerabilityOut])
def list_vulns(db: Session = Depends(get_db)):
    rows = (
        db.query(Vulnerability)
        .options(
            joinedload(Vulnerability.docker_env),
            joinedload(Vulnerability.artifact),
            joinedload(Vulnerability.phase_runs),
        )
        .order_by(Vulnerability.id.desc())
        .all()
    )
    return [_vuln_out(r) for r in rows]


@router.get("/{vuln_id}", response_model=VulnerabilityOut)
def get_vuln(vuln_id: int, db: Session = Depends(get_db)):
    row = (
        db.query(Vulnerability)
        .options(
            joinedload(Vulnerability.docker_env),
            joinedload(Vulnerability.artifact),
            joinedload(Vulnerability.phase_runs),
        )
        .filter(Vulnerability.id == vuln_id)
        .first()
    )
    if not row:
        raise HTTPException(404, "vulnerability not found")
    return _vuln_out(row)


@router.get("/{vuln_id}/log")
def get_vuln_log(vuln_id: int, offset: int = 0, db: Session = Depends(get_db)):
    row = db.get(Vulnerability, vuln_id)
    if not row:
        raise HTTPException(404, "vulnerability not found")
    text, new_offset = live_log.read_vuln_from(row.job_id, vuln_id, offset)
    return {"offset": new_offset, "text": text}


@router.get("/{vuln_id}/events")
def get_vuln_events(vuln_id: int, offset: int = 0, db: Session = Depends(get_db)):
    row = db.get(Vulnerability, vuln_id)
    if not row:
        raise HTTPException(404, "vulnerability not found")
    events, new_offset = live_log.read_vuln_events_from(row.job_id, vuln_id, offset)
    return {"offset": new_offset, "events": events}


@router.get("/{vuln_id}/log/tail", response_class=PlainTextResponse)
def get_vuln_log_tail(vuln_id: int, db: Session = Depends(get_db)):
    row = db.get(Vulnerability, vuln_id)
    if not row:
        raise HTTPException(404, "vulnerability not found")
    return live_log.tail_vuln(row.job_id, vuln_id)


@router.get("/{vuln_id}/stream")
async def stream_vuln(vuln_id: int, db: Session = Depends(get_db)):
    row = db.get(Vulnerability, vuln_id)
    if not row:
        raise HTTPException(404, "vulnerability not found")
    job_id = row.job_id

    async def event_generator():
        offset = 0
        last_status: str | None = None
        idle_after_done = 0
        while idle_after_done < 6:
            events, offset = live_log.read_vuln_events_from(job_id, vuln_id, offset)
            for ev in events:
                payload = json.dumps({"type": "event", **ev}, ensure_ascii=False)
                yield f"data: {payload}\n\n"
                idle_after_done = 0

            with SessionLocal() as session:
                vuln = session.get(Vulnerability, vuln_id)
                if not vuln:
                    break
                status = vuln.status
                error = vuln.error

            if status != last_status:
                last_status = status
                payload = json.dumps(
                    {"type": "status", "status": status, "error": error},
                    ensure_ascii=False,
                )
                yield f"data: {payload}\n\n"

            if status not in ACTIVE_VULN_STATUSES and last_status is not None:
                idle_after_done += 1
            else:
                idle_after_done = 0

            await asyncio.sleep(0.35)

        yield f"data: {json.dumps({'type': 'end'})}\n\n"

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@router.post("/{vuln_id}/rerun", response_model=VulnerabilityOut)
def rerun_vuln(vuln_id: int, body: RerunRequest, db: Session = Depends(get_db)):
    row = db.get(Vulnerability, vuln_id)
    if not row:
        raise HTTPException(404, "vulnerability not found")
    if body.phase == "discover":
        raise HTTPException(400, "use job rerun for discover")
    if body.phase not in ("docker", "poc"):
        raise HTTPException(400, "unsupported phase")
    row.status = "queued"
    row.error = None
    db.commit()
    pipeline_manager.rerun_vuln_phase(
        vuln_id, body.phase, resume=body.resume, instruction=body.instruction
    )
    return get_vuln(vuln_id, db)


@router.get("/{vuln_id}/artifacts/{kind}", response_model=ArtifactContentOut)
def get_artifact_content(vuln_id: int, kind: str, db: Session = Depends(get_db)):
    row = (
        db.query(Vulnerability)
        .options(joinedload(Vulnerability.artifact))
        .filter(Vulnerability.id == vuln_id)
        .first()
    )
    if not row or not row.artifact:
        raise HTTPException(404, "artifact not found")
    art = row.artifact
    if kind == "report":
        path = Path(art.report_path) if art.report_path else None
        if not path or not path.exists():
            raise HTTPException(404, "report missing")
        return ArtifactContentOut(kind=kind, path=str(path), content=path.read_text(encoding="utf-8", errors="replace"))
    if kind == "poc":
        path = Path(art.poc_path) if art.poc_path else None
        if not path or not path.exists():
            raise HTTPException(404, "poc missing")
        files = [
            {
                "path": str(p.relative_to(path)),
                "content": p.read_text(encoding="utf-8", errors="replace")[:100_000],
            }
            for p in _list_poc_scripts(path)
        ]
        return ArtifactContentOut(kind=kind, path=str(path), files=files)
    if kind == "nuclei":
        path = Path(art.nuclei_path) if art.nuclei_path else None
        if not path or not path.exists():
            raise HTTPException(404, "nuclei missing")
        files = []
        for p in sorted(path.glob("*.y*ml")):
            files.append(
                {
                    "path": p.name,
                    "content": p.read_text(encoding="utf-8", errors="replace"),
                }
            )
        return ArtifactContentOut(kind=kind, path=str(path), files=files)
    if kind == "exp":
        path = Path(art.exp_path) if art.exp_path else None
        if not path or not path.exists():
            raise HTTPException(404, "exp missing")
        files = [
            {
                "path": p.name,
                "content": p.read_text(encoding="utf-8", errors="replace")[:100_000],
            }
            for p in _list_exp_files(path)
        ]
        return ArtifactContentOut(kind=kind, path=str(path), files=files)
    raise HTTPException(400, "kind must be report|poc|nuclei|exp")


@router.get("/{vuln_id}/phases/{phase_run_id}/log")
def get_phase_log(vuln_id: int, phase_run_id: int, db: Session = Depends(get_db)):
    run = db.get(PhaseRun, phase_run_id)
    if not run:
        raise HTTPException(404, "phase run not found")
    if run.vulnerability_id is not None and run.vulnerability_id != vuln_id:
        raise HTTPException(404, "phase run not found")
    if not run.log_path or not Path(run.log_path).exists():
        raise HTTPException(404, "log missing")
    return PlainTextResponse(Path(run.log_path).read_text(encoding="utf-8", errors="replace"))


@router.get("/{vuln_id}/artifacts/{kind}/download")
def download_artifact_file(
    vuln_id: int,
    kind: str,
    file: str | None = Query(default=None),
    db: Session = Depends(get_db),
):
    row = (
        db.query(Vulnerability)
        .options(joinedload(Vulnerability.artifact))
        .filter(Vulnerability.id == vuln_id)
        .first()
    )
    if not row or not row.artifact:
        raise HTTPException(404, "artifact not found")
    if kind not in {"report", "poc", "nuclei", "exp"}:
        raise HTTPException(400, "kind must be report|poc|nuclei|exp")

    slug = row.identifier.replace("/", "_") or f"vuln-{vuln_id}"

    if kind == "report":
        path = Path(row.artifact.report_path) if row.artifact.report_path else None
        if not path or not path.exists():
            raise HTTPException(404, "report missing")
        return FileResponse(path, filename=f"{slug}-report.md", media_type="text/markdown")

    if kind == "poc":
        base = Path(row.artifact.poc_path) if row.artifact.poc_path else None
        if not base or not base.exists():
            raise HTTPException(404, "poc missing")
        if file:
            target = (base / file).resolve()
            if not str(target).startswith(str(base.resolve())) or not _is_poc_script(target, base):
                raise HTTPException(404, "poc file missing")
            return FileResponse(target, filename=target.name)
        scripts = _list_poc_scripts(base)
        if not scripts:
            raise HTTPException(404, "poc scripts missing")
        if len(scripts) == 1:
            return FileResponse(scripts[0], filename=scripts[0].name)
        data = _zip_files([(str(p.relative_to(base)), p) for p in scripts])
        return Response(
            content=data,
            media_type="application/zip",
            headers={"Content-Disposition": f'attachment; filename="{slug}-poc.zip"'},
        )

    if kind == "exp":
        base = Path(row.artifact.exp_path) if row.artifact.exp_path else None
        if not base or not base.exists():
            raise HTTPException(404, "exp missing")
        if file:
            target = (base / file).resolve()
            if not str(target).startswith(str(base.resolve())) or not _is_exp_file(target):
                raise HTTPException(404, "exp file missing")
            return FileResponse(target, filename=target.name)
        files = _list_exp_files(base)
        if not files:
            raise HTTPException(404, "exp files missing")
        if len(files) == 1:
            return FileResponse(files[0], filename=files[0].name)
        data = _zip_files([(p.name, p) for p in files])
        return Response(
            content=data,
            media_type="application/zip",
            headers={"Content-Disposition": f'attachment; filename="{slug}-exp.zip"'},
        )

    # nuclei
    base = Path(row.artifact.nuclei_path) if row.artifact.nuclei_path else None
    if not base or not base.exists():
        raise HTTPException(404, "nuclei missing")
    if file:
        target = (base / file).resolve()
        if not str(target).startswith(str(base.resolve())) or not target.is_file():
            raise HTTPException(404, "nuclei file missing")
        return FileResponse(target, filename=target.name)
    templates = sorted(base.glob("*.y*ml"))
    if not templates:
        raise HTTPException(404, "nuclei templates missing")
    if len(templates) == 1:
        return FileResponse(templates[0], filename=templates[0].name)
    data = _zip_files([(p.name, p) for p in templates])
    return Response(
        content=data,
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{slug}-nuclei.zip"'},
    )
