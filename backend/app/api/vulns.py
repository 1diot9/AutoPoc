import asyncio
import io
import json
import zipfile
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import FileResponse, PlainTextResponse, Response, StreamingResponse
from sqlalchemy import or_
from sqlalchemy.orm import Session, joinedload

from ..models import PhaseRun, SessionLocal, Vulnerability, get_db
from ..schemas import (
    ArtifactContentOut,
    FailureReasonItemOut,
    FailureReasonsOut,
    PocArgMeta,
    PocRunMetaOut,
    PocRunRequest,
    PocScriptMeta,
    RerunRequest,
    VulnAliasesUpdate,
    VulnDownloadRequest,
    VulnerabilityListOut,
    VulnerabilityOut,
)
from ..services import poc_runner
from ..services.aliases import dumps_aliases, parse_aliases
from ..services.enten_exp import detect_app_slug, is_exp_file, list_exp_files, pack_relpath
from ..services.live_log import live_log
from ..services.pipeline import pipeline_manager

router = APIRouter(prefix="/api/vulns", tags=["vulns"])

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
_POC_SKIP_NAMES = frozenset({"result.json", "env.json", "vuln.json", "failure_reason.md"})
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


def _zip_files(files: list[tuple[str, Path]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for arcname, path in files:
            zf.write(path, arcname)
    return buf.getvalue()


def _vuln_slug(row: Vulnerability) -> str:
    base = (row.identifier or "").replace("/", "_").replace("\\", "_").strip()
    return base or f"vuln-{row.id}"


def _arcname(prefix: str, *parts: str) -> str:
    bits = [prefix, *parts] if prefix else list(parts)
    return "/".join(bits)


def _collect_vuln_pack_files(row: Vulnerability, prefix: str = "") -> list[tuple[str, Path]]:
    """收集单漏洞可下载产物：report / poc / nuclei / exp。"""
    art = row.artifact
    if not art:
        return []
    files: list[tuple[str, Path]] = []
    seen: set[str] = set()

    def add(arc: str, path: Path) -> None:
        if arc in seen or not path.is_file():
            return
        seen.add(arc)
        files.append((arc, path))

    if art.report_path:
        report = Path(art.report_path)
        if report.exists():
            add(_arcname(prefix, "report.md"), report)

    if art.poc_path:
        poc_root = Path(art.poc_path)
        if poc_root.exists():
            for p in _list_poc_scripts(poc_root):
                add(_arcname(prefix, "poc", str(p.relative_to(poc_root))), p)
            for name in ("README.md", "readme.md", "README.txt"):
                readme = poc_root / name
                if readme.is_file():
                    add(_arcname(prefix, "poc", name), readme)

    if art.nuclei_path:
        nuclei_root = Path(art.nuclei_path)
        if nuclei_root.exists():
            for p in sorted(nuclei_root.glob("*.y*ml")):
                if p.is_file() and not p.name.startswith("."):
                    add(_arcname(prefix, "nuclei", p.name), p)

    if art.exp_path:
        exp_root = Path(art.exp_path)
        if exp_root.exists():
            # Enten 打包布局：{组件名}/xxx.go + xxx.yml（可直接落到 modules/exps/）
            app = detect_app_slug(exp_root, component=row.component, fallback=_vuln_slug(row))
            for p in list_exp_files(exp_root):
                rel = pack_relpath(p, exp_root, app)
                add(_arcname(prefix, *Path(rel).parts), p)

    return files


def _zip_response(files: list[tuple[str, Path]], filename: str) -> Response:
    if not files:
        raise HTTPException(404, "no downloadable artifacts")
    data = _zip_files(files)
    return Response(
        content=data,
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def _load_vulns_with_artifacts(db: Session, vuln_ids: list[int] | None = None) -> list[Vulnerability]:
    q = (
        db.query(Vulnerability)
        .options(joinedload(Vulnerability.artifact))
        .order_by(Vulnerability.id.asc())
    )
    if vuln_ids is not None:
        q = q.filter(Vulnerability.id.in_(vuln_ids))
    rows = q.all()
    if vuln_ids is not None:
        by_id = {r.id: r for r in rows}
        return [by_id[i] for i in vuln_ids if i in by_id]
    return rows


def _vuln_out(row: Vulnerability) -> VulnerabilityOut:
    out = VulnerabilityOut.model_validate(row)
    out.aliases = parse_aliases(row.aliases)
    out.job_mode = row.job.mode if row.job else None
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


@router.get("", response_model=list[VulnerabilityListOut])
def list_vulns(
    q: str | None = Query(
        None,
        description="自由文本模糊搜索，匹配 identifier / title / summary / component / aliases",
    ),
    db: Session = Depends(get_db),
):
    """列表接口只返回侧栏所需字段，避免对每条漏洞扫描 live.events / 序列化 phase_runs。"""
    query = db.query(Vulnerability).options(
        joinedload(Vulnerability.docker_env),
        joinedload(Vulnerability.job),
    )
    if q and q.strip():
        term = f"%{q.strip()}%"
        query = query.filter(
            or_(
                Vulnerability.identifier.ilike(term),
                Vulnerability.title.ilike(term),
                Vulnerability.summary.ilike(term),
                Vulnerability.component.ilike(term),
                Vulnerability.aliases.ilike(term),
            )
        )
    rows = query.order_by(Vulnerability.id.desc()).all()
    return [
        VulnerabilityListOut(
            id=r.id,
            job_id=r.job_id,
            identifier=r.identifier,
            title=r.title,
            summary=r.summary,
            component=r.component,
            vuln_type=r.vuln_type,
            severity=r.severity,
            aliases=parse_aliases(r.aliases),
            status=r.status,
            updated_at=r.updated_at,
            target_url=r.docker_env.target_url if r.docker_env else None,
            job_mode=r.job.mode if r.job else None,
        )
        for r in rows
    ]


@router.get("/download/completed")
def download_completed_packs(db: Session = Depends(get_db)):
    """一键打包下载全部 status=completed 的漏洞产物。"""
    rows = (
        db.query(Vulnerability)
        .options(joinedload(Vulnerability.artifact))
        .filter(Vulnerability.status == "completed")
        .order_by(Vulnerability.id.asc())
        .all()
    )
    files: list[tuple[str, Path]] = []
    for row in rows:
        prefix = f"{row.id}-{_vuln_slug(row)}"
        files.extend(_collect_vuln_pack_files(row, prefix))
    return _zip_response(files, "autopoc-completed.zip")


@router.post("/download")
def download_batch_packs(body: VulnDownloadRequest, db: Session = Depends(get_db)):
    """批量打包下载指定漏洞产物。"""
    rows = _load_vulns_with_artifacts(db, body.ids)
    if not rows:
        raise HTTPException(404, "vulnerabilities not found")
    files: list[tuple[str, Path]] = []
    for row in rows:
        prefix = f"{row.id}-{_vuln_slug(row)}"
        files.extend(_collect_vuln_pack_files(row, prefix))
    return _zip_response(files, f"autopoc-selected-{len(rows)}.zip")


@router.get("/{vuln_id}/download")
def download_vuln_pack(vuln_id: int, db: Session = Depends(get_db)):
    """一键打包下载单个漏洞的 report / poc / nuclei / exp。"""
    row = (
        db.query(Vulnerability)
        .options(joinedload(Vulnerability.artifact))
        .filter(Vulnerability.id == vuln_id)
        .first()
    )
    if not row:
        raise HTTPException(404, "vulnerability not found")
    slug = _vuln_slug(row)
    files = _collect_vuln_pack_files(row, slug)
    return _zip_response(files, f"{slug}-artifacts.zip")


@router.get("/{vuln_id}", response_model=VulnerabilityOut)
def get_vuln(vuln_id: int, db: Session = Depends(get_db)):
    row = (
        db.query(Vulnerability)
        .options(
            joinedload(Vulnerability.docker_env),
            joinedload(Vulnerability.artifact),
            joinedload(Vulnerability.phase_runs),
            joinedload(Vulnerability.job),
        )
        .filter(Vulnerability.id == vuln_id)
        .first()
    )
    if not row:
        raise HTTPException(404, "vulnerability not found")
    return _vuln_out(row)


@router.patch("/{vuln_id}", response_model=VulnerabilityOut)
def patch_vuln(vuln_id: int, body: VulnAliasesUpdate, db: Session = Depends(get_db)):
    row = (
        db.query(Vulnerability)
        .options(
            joinedload(Vulnerability.docker_env),
            joinedload(Vulnerability.artifact),
            joinedload(Vulnerability.phase_runs),
            joinedload(Vulnerability.job),
        )
        .filter(Vulnerability.id == vuln_id)
        .first()
    )
    if not row:
        raise HTTPException(404, "vulnerability not found")
    cleaned = parse_aliases(body.aliases)
    for a in cleaned:
        if len(a) > 256:
            raise HTTPException(400, "alias too long")
    row.aliases = dumps_aliases(cleaned)
    db.commit()
    row = (
        db.query(Vulnerability)
        .options(
            joinedload(Vulnerability.docker_env),
            joinedload(Vulnerability.artifact),
            joinedload(Vulnerability.phase_runs),
            joinedload(Vulnerability.job),
        )
        .filter(Vulnerability.id == vuln_id)
        .first()
    )
    assert row is not None
    return _vuln_out(row)


@router.delete("/{vuln_id}", status_code=204)
def delete_vuln(vuln_id: int, db: Session = Depends(get_db)):
    """手动删除漏洞建档（含 docker/artifact 记录与磁盘目录）。discover 重跑不会自动删除。"""
    import shutil

    from ..config import JOBS_DIR
    from ..services.docker_service import docker_service

    row = (
        db.query(Vulnerability)
        .options(joinedload(Vulnerability.docker_env))
        .filter(Vulnerability.id == vuln_id)
        .first()
    )
    if not row:
        raise HTTPException(404, "vulnerability not found")

    job_id = row.job_id
    ident = row.identifier
    env = row.docker_env
    if env and env.container_id:
        try:
            if docker_service.ping() and docker_service.is_autopoc_container(env.container_id):
                docker_service.remove(env.container_id, force=True)
        except Exception:  # noqa: BLE001
            pass

    disk = JOBS_DIR / str(job_id) / "vulns" / str(vuln_id)
    db.delete(row)
    db.commit()
    if disk.exists():
        shutil.rmtree(disk, ignore_errors=True)
    live_log.append(job_id, f"用户删除漏洞 {ident} (id={vuln_id})", source="system")
    return Response(status_code=204)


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
async def stream_vuln(vuln_id: int, request: Request, db: Session = Depends(get_db)):
    row = db.get(Vulnerability, vuln_id)
    if not row:
        raise HTTPException(404, "vulnerability not found")
    job_id = row.job_id

    async def event_generator():
        offset = 0
        last_status: str | None = None
        # 客户端保持连接期间一直推送：空闲漏洞也可能随后被手动/自动模式启动，
        # 不能因短暂非 ACTIVE 就 end，否则 logs 需整页刷新才能看到 Codex 输出。
        # 必须在断开 / 服务 reload 时退出，否则会拖住 uvicorn graceful shutdown。
        while True:
            if await request.is_disconnected():
                break
            events, offset = live_log.read_vuln_events_from(job_id, vuln_id, offset)
            for ev in events:
                payload = json.dumps({"type": "event", **ev}, ensure_ascii=False)
                yield f"data: {payload}\n\n"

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

            await asyncio.sleep(0.35)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@router.post("/{vuln_id}/rerun", response_model=VulnerabilityOut)
def rerun_vuln(vuln_id: int, body: RerunRequest, db: Session = Depends(get_db)):
    row = (
        db.query(Vulnerability)
        .options(joinedload(Vulnerability.job))
        .filter(Vulnerability.id == vuln_id)
        .first()
    )
    if not row:
        raise HTTPException(404, "vulnerability not found")
    if body.phase == "discover":
        raise HTTPException(400, "use job rerun for discover")
    if body.phase not in ("docker", "poc"):
        raise HTTPException(400, "unsupported phase")
    if body.phase == "docker" and row.job and row.job.mode == "closed_source":
        raise HTTPException(400, "闭源漏洞无 Docker 靶场，请直接运行 poc")
    row.status = "queued"
    row.error = None
    db.commit()
    pipeline_manager.rerun_vuln_phase(
        vuln_id, body.phase, resume=body.resume, instruction=body.instruction
    )
    return get_vuln(vuln_id, db)


def _poc_root_or_404(row: Vulnerability) -> Path:
    if not row.artifact or not row.artifact.poc_path:
        raise HTTPException(404, "poc missing")
    root = Path(row.artifact.poc_path)
    if not root.is_dir():
        raise HTTPException(404, "poc missing")
    return root


@router.get("/{vuln_id}/poc/run/meta", response_model=PocRunMetaOut)
def get_poc_run_meta(vuln_id: int, db: Session = Depends(get_db)):
    """列出可一键复现的 Python PoC 及其 argparse 参数元数据。"""
    row = (
        db.query(Vulnerability)
        .options(joinedload(Vulnerability.artifact), joinedload(Vulnerability.docker_env))
        .filter(Vulnerability.id == vuln_id)
        .first()
    )
    if not row:
        raise HTTPException(404, "vulnerability not found")

    target_url = row.docker_env.target_url if row.docker_env else None
    docker_status = row.docker_env.status if row.docker_env else None
    host_port = row.docker_env.host_port if row.docker_env else None
    suggested = poc_runner.build_suggested_defaults(target_url, host_port)

    if not row.artifact or not row.artifact.poc_path:
        return PocRunMetaOut(
            scripts=[],
            target_url=target_url,
            docker_status=docker_status,
            suggested=suggested,
        )

    root = Path(row.artifact.poc_path)
    if not root.is_dir():
        return PocRunMetaOut(
            scripts=[],
            target_url=target_url,
            docker_status=docker_status,
            suggested=suggested,
        )

    scripts: list[PocScriptMeta] = []
    for path in poc_runner.list_python_pocs(root):
        rel = str(path.relative_to(root.resolve())).replace("\\", "/")
        description, args, parse_ok = poc_runner.parse_argparse_script(path)
        scripts.append(
            PocScriptMeta(
                path=rel,
                description=description,
                parse_ok=parse_ok,
                args=[
                    PocArgMeta(
                        name=a["name"],
                        flags=a.get("flags") or [],
                        positional=bool(a.get("positional")),
                        required=bool(a.get("required")),
                        arg_type=a.get("arg_type") or "str",
                        default=a.get("default"),
                        help=a.get("help"),
                        choices=a.get("choices"),
                    )
                    for a in args
                ],
            )
        )
    return PocRunMetaOut(
        scripts=scripts,
        target_url=target_url,
        docker_status=docker_status,
        suggested=suggested,
    )


@router.post("/{vuln_id}/poc/run")
def run_poc(vuln_id: int, body: PocRunRequest, db: Session = Depends(get_db)):
    """在本机执行指定 Python PoC，以 SSE 实时推送 stdout/stderr。"""
    row = (
        db.query(Vulnerability)
        .options(joinedload(Vulnerability.artifact))
        .filter(Vulnerability.id == vuln_id)
        .first()
    )
    if not row:
        raise HTTPException(404, "vulnerability not found")
    root = _poc_root_or_404(row)

    def event_generator():
        try:
            for ev in poc_runner.iter_poc_events(
                root,
                body.script,
                args=body.args,
                extra_args=body.extra_args,
            ):
                payload = json.dumps(ev, ensure_ascii=False)
                yield f"data: {payload}\n\n"
        except Exception as exc:  # noqa: BLE001
            payload = json.dumps({"type": "error", "message": str(exc)}, ensure_ascii=False)
            yield f"data: {payload}\n\n"

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@router.get("/{vuln_id}/failure-reasons", response_model=FailureReasonsOut)
def get_failure_reasons(vuln_id: int, db: Session = Depends(get_db)):
    """读取 docker/poc 阶段 conclude 落盘的 failure_reason.md（不存在则省略）。"""
    from ..config import JOBS_DIR
    from ..services.paths import FAILURE_REASON_NAME

    row = db.get(Vulnerability, vuln_id)
    if not row:
        raise HTTPException(404, "vulnerability not found")

    base = JOBS_DIR / str(row.job_id) / "vulns" / str(row.id)
    items: list[FailureReasonItemOut] = []
    for phase in ("docker", "poc"):
        path = base / phase / FAILURE_REASON_NAME
        if not path.is_file():
            continue
        items.append(
            FailureReasonItemOut(
                phase=phase,
                path=str(path),
                content=path.read_text(encoding="utf-8", errors="replace"),
            )
        )
    return FailureReasonsOut(items=items)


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
                "path": str(p.relative_to(path)).replace("\\", "/"),
                "content": p.read_text(encoding="utf-8", errors="replace")[:100_000],
            }
            for p in list_exp_files(path)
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
            if not str(target).startswith(str(base.resolve())) or not is_exp_file(target):
                raise HTTPException(404, "exp file missing")
            return FileResponse(target, filename=target.name)
        files = list_exp_files(base)
        if not files:
            raise HTTPException(404, "exp files missing")
        app = detect_app_slug(base, component=row.component, fallback=slug)
        # Enten 布局：{组件名}/xxx.go + xxx.yml
        data = _zip_files([(pack_relpath(p, base, app), p) for p in files])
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
