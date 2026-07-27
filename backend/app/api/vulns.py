from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse, PlainTextResponse
from sqlalchemy.orm import Session, joinedload

from ..models import PhaseRun, Vulnerability, get_db
from ..schemas import ArtifactContentOut, RerunRequest, VulnerabilityOut
from ..services.pipeline import pipeline_manager

router = APIRouter(prefix="/api/vulns", tags=["vulns"])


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
    return [VulnerabilityOut.model_validate(r) for r in rows]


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
    return VulnerabilityOut.model_validate(row)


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
    pipeline_manager.rerun_vuln_phase(vuln_id, body.phase)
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
        files = []
        for p in sorted(path.rglob("*")):
            if p.is_file() and p.name != "result.json" and "logs" not in p.parts:
                rel = str(p.relative_to(path))
                files.append(
                    {
                        "path": rel,
                        "content": p.read_text(encoding="utf-8", errors="replace")[:100_000],
                    }
                )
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
    raise HTTPException(400, "kind must be report|poc|nuclei")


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
def download_artifact_file(vuln_id: int, kind: str, file: str, db: Session = Depends(get_db)):
    row = (
        db.query(Vulnerability)
        .options(joinedload(Vulnerability.artifact))
        .filter(Vulnerability.id == vuln_id)
        .first()
    )
    if not row or not row.artifact:
        raise HTTPException(404, "artifact not found")
    if kind == "report":
        path = Path(row.artifact.report_path) if row.artifact.report_path else None
        if not path or not path.exists():
            raise HTTPException(404)
        return FileResponse(path)
    base = Path(row.artifact.poc_path if kind == "poc" else row.artifact.nuclei_path or "")
    target = (base / file).resolve()
    if not str(target).startswith(str(base.resolve())) or not target.exists():
        raise HTTPException(404)
    return FileResponse(target)
