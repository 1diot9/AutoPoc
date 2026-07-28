"""Agent 漏洞知识库：查询 completed 漏洞元数据与产物（相对路径，无本机绝对路径）。"""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Literal

from sqlalchemy import or_
from sqlalchemy.orm import Session, joinedload

from ..models import Artifact, SessionLocal, Vulnerability

ArtifactKind = Literal["report", "poc", "nuclei", "exp"]

DEFAULT_MAX_CHARS = 30_000
HARD_CHUNK_MAX = 100_000
DEFAULT_SEARCH_LIMIT = 10
MAX_SEARCH_LIMIT = 50

_POC_SKIP_DIRS = frozenset({"logs", "__pycache__", ".git", "node_modules"})
_POC_SKIP_NAMES = frozenset({"result.json", "env.json", "vuln.json"})
_TEXT_EXTS = frozenset(
    {
        ".py",
        ".md",
        ".txt",
        ".json",
        ".yml",
        ".yaml",
        ".xml",
        ".sql",
        ".sh",
        ".bash",
        ".js",
        ".ts",
        ".go",
        ".java",
        ".jsp",
        ".html",
        ".css",
        ".toml",
        ".ini",
        ".cfg",
        ".conf",
        ".properties",
        ".b64",
        ".payload",
    }
)
_EXP_EXTS = frozenset({".go", ".yml", ".yaml"})
_NUCLEI_EXTS = frozenset({".yml", ".yaml"})


class VulnKbError(Exception):
    """可映射为工具错误信息的业务异常。"""

    def __init__(self, message: str, *, code: str = "error") -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass
class ArtifactFileInfo:
    path: str
    size: int
    sha256: str | None = None


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _is_under(root: Path, candidate: Path) -> bool:
    try:
        candidate.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def _artifact_root(art: Artifact, kind: ArtifactKind) -> Path | None:
    if kind == "report":
        if not art.report_path:
            return None
        p = Path(art.report_path)
        return p if p.is_file() else None
    mapping = {
        "poc": art.poc_path,
        "nuclei": art.nuclei_path,
        "exp": art.exp_path,
    }
    raw = mapping[kind]
    if not raw:
        return None
    p = Path(raw)
    return p if p.exists() else None


def _has_artifact(art: Artifact | None, kind: ArtifactKind) -> bool:
    if not art:
        return False
    root = _artifact_root(art, kind)
    if root is None:
        return False
    if kind == "report":
        return root.is_file()
    return bool(_list_files_on_disk(art, kind))


def _list_files_on_disk(art: Artifact, kind: ArtifactKind) -> list[ArtifactFileInfo]:
    root = _artifact_root(art, kind)
    if root is None:
        return []

    files: list[Path] = []
    if kind == "report":
        files = [root]
    elif kind == "poc":
        if not root.is_dir():
            return []
        for p in sorted(root.rglob("*")):
            if not p.is_file():
                continue
            rel_parts = p.relative_to(root).parts
            if any(part in _POC_SKIP_DIRS for part in rel_parts):
                continue
            if p.name in _POC_SKIP_NAMES or p.name.startswith("."):
                continue
            if p.suffix.lower() in _TEXT_EXTS or p.suffix == "":
                files.append(p)
    elif kind == "nuclei":
        if not root.is_dir():
            return []
        files = sorted(
            p
            for p in root.rglob("*")
            if p.is_file() and not p.name.startswith(".") and p.suffix.lower() in _NUCLEI_EXTS
        )
    elif kind == "exp":
        if not root.is_dir():
            return []
        files = sorted(
            p
            for p in root.iterdir()
            if p.is_file() and not p.name.startswith(".") and p.suffix.lower() in _EXP_EXTS
        )

    out: list[ArtifactFileInfo] = []
    for p in files:
        if kind == "report":
            rel = "report.md"
        else:
            rel = str(p.relative_to(root)).replace("\\", "/")
        try:
            size = p.stat().st_size
        except OSError:
            continue
        try:
            digest = _sha256_file(p)
        except OSError:
            digest = None
        out.append(ArtifactFileInfo(path=rel, size=size, sha256=digest))
    return out


def _resolve_file(art: Artifact, kind: ArtifactKind, rel_path: str | None) -> tuple[str, Path]:
    root = _artifact_root(art, kind)
    if root is None:
        raise VulnKbError(f"{kind} artifact missing", code="not_found")

    if kind == "report":
        if rel_path and rel_path not in {"report.md", Path(root).name, "."}:
            raise VulnKbError("report path must be report.md", code="bad_path")
        return "report.md", root

    if not root.is_dir():
        raise VulnKbError(f"{kind} root missing", code="not_found")

    listed = _list_files_on_disk(art, kind)
    if not listed:
        raise VulnKbError(f"no {kind} files", code="not_found")

    if not rel_path:
        if len(listed) == 1:
            rel_path = listed[0].path
        else:
            names = ", ".join(f.path for f in listed[:20])
            raise VulnKbError(
                f"multiple {kind} files; pass path. available: {names}",
                code="need_path",
            )

    rel_norm = rel_path.replace("\\", "/").lstrip("/")
    if ".." in Path(rel_norm).parts:
        raise VulnKbError("path traversal rejected", code="bad_path")

    target = (root / rel_norm).resolve()
    if not _is_under(root, target) or not target.is_file():
        raise VulnKbError(f"file not found: {rel_norm}", code="not_found")

    allowed = {f.path for f in listed}
    if rel_norm not in allowed:
        raise VulnKbError(f"file not in {kind} listing: {rel_norm}", code="not_found")

    return rel_norm, target


def _vuln_hit(row: Vulnerability) -> dict[str, Any]:
    art = row.artifact
    return {
        "id": row.id,
        "identifier": row.identifier,
        "title": row.title,
        "component": row.component,
        "vuln_type": row.vuln_type,
        "severity": row.severity,
        "status": row.status,
        "has_report": _has_artifact(art, "report"),
        "has_poc": _has_artifact(art, "poc"),
        "has_nuclei": _has_artifact(art, "nuclei"),
        "has_exp": _has_artifact(art, "exp"),
    }


def search_vulns(
    *,
    q: str | None = None,
    component: str | None = None,
    vuln_type: str | None = None,
    severity: str | None = None,
    identifier: str | None = None,
    status: str = "completed",
    limit: int = DEFAULT_SEARCH_LIMIT,
    db: Session | None = None,
) -> dict[str, Any]:
    """检索漏洞；默认仅 completed。"""
    own_session = db is None
    if own_session:
        db = SessionLocal()
    assert db is not None
    try:
        limit = max(1, min(int(limit or DEFAULT_SEARCH_LIMIT), MAX_SEARCH_LIMIT))
        query = db.query(Vulnerability).options(joinedload(Vulnerability.artifact))
        if status and status.lower() != "any":
            query = query.filter(Vulnerability.status == status)
        if component:
            query = query.filter(Vulnerability.component.ilike(f"%{component.strip()}%"))
        if vuln_type:
            query = query.filter(Vulnerability.vuln_type == vuln_type.strip().lower())
        if severity:
            query = query.filter(Vulnerability.severity.ilike(severity.strip()))
        if identifier:
            query = query.filter(Vulnerability.identifier.ilike(f"%{identifier.strip()}%"))
        if q and q.strip():
            term = f"%{q.strip()}%"
            query = query.filter(
                or_(
                    Vulnerability.identifier.ilike(term),
                    Vulnerability.title.ilike(term),
                    Vulnerability.summary.ilike(term),
                    Vulnerability.component.ilike(term),
                )
            )
        rows = query.order_by(Vulnerability.id.desc()).limit(limit).all()
        return {"count": len(rows), "limit": limit, "status_filter": status, "items": [_vuln_hit(r) for r in rows]}
    finally:
        if own_session:
            db.close()


def get_vuln(
    *,
    vuln_id: int | None = None,
    identifier: str | None = None,
    include_files: bool = True,
    db: Session | None = None,
) -> dict[str, Any]:
    """按 id 或 identifier 取详情与相对文件清单。"""
    if vuln_id is None and not identifier:
        raise VulnKbError("provide vuln_id or identifier", code="bad_request")

    own_session = db is None
    if own_session:
        db = SessionLocal()
    assert db is not None
    try:
        query = db.query(Vulnerability).options(joinedload(Vulnerability.artifact))
        row: Vulnerability | None = None
        if vuln_id is not None:
            row = query.filter(Vulnerability.id == int(vuln_id)).first()
        if row is None and identifier:
            row = (
                query.filter(Vulnerability.identifier.ilike(identifier.strip()))
                .order_by(Vulnerability.id.desc())
                .first()
            )
        if not row:
            raise VulnKbError("vulnerability not found", code="not_found")

        art = row.artifact
        files: dict[str, list[dict[str, Any]]] = {}
        if include_files and art:
            for kind in ("report", "poc", "nuclei", "exp"):
                files[kind] = [asdict(f) for f in _list_files_on_disk(art, kind)]  # type: ignore[arg-type]

        return {
            "id": row.id,
            "job_id": row.job_id,
            "identifier": row.identifier,
            "title": row.title,
            "summary": row.summary,
            "component": row.component,
            "vuln_type": row.vuln_type,
            "severity": row.severity,
            "source_url": row.source_url,
            "affected_versions": row.affected_versions,
            "status": row.status,
            "reproduction_result": art.reproduction_result if art else None,
            "nuclei_result": art.nuclei_result if art else None,
            "notes": art.notes if art else None,
            "has_report": _has_artifact(art, "report"),
            "has_poc": _has_artifact(art, "poc"),
            "has_nuclei": _has_artifact(art, "nuclei"),
            "has_exp": _has_artifact(art, "exp"),
            "files": files,
        }
    finally:
        if own_session:
            db.close()


def list_artifact_files(
    *,
    vuln_id: int,
    kind: ArtifactKind,
    db: Session | None = None,
) -> dict[str, Any]:
    if kind not in {"report", "poc", "nuclei", "exp"}:
        raise VulnKbError("kind must be report|poc|nuclei|exp", code="bad_request")

    own_session = db is None
    if own_session:
        db = SessionLocal()
    assert db is not None
    try:
        row = (
            db.query(Vulnerability)
            .options(joinedload(Vulnerability.artifact))
            .filter(Vulnerability.id == int(vuln_id))
            .first()
        )
        if not row or not row.artifact:
            raise VulnKbError("vulnerability or artifact not found", code="not_found")
        files = [asdict(f) for f in _list_files_on_disk(row.artifact, kind)]
        return {"vuln_id": row.id, "identifier": row.identifier, "kind": kind, "files": files}
    finally:
        if own_session:
            db.close()


def get_artifact(
    *,
    vuln_id: int,
    kind: ArtifactKind,
    path: str | None = None,
    offset: int = 0,
    max_chars: int = DEFAULT_MAX_CHARS,
    full: bool = False,
    db: Session | None = None,
) -> dict[str, Any]:
    """读取产物文本；默认截断，可用 offset 分页或 full=True 拉全文（仍按块上限分页）。"""
    if kind not in {"report", "poc", "nuclei", "exp"}:
        raise VulnKbError("kind must be report|poc|nuclei|exp", code="bad_request")

    own_session = db is None
    if own_session:
        db = SessionLocal()
    assert db is not None
    try:
        row = (
            db.query(Vulnerability)
            .options(joinedload(Vulnerability.artifact))
            .filter(Vulnerability.id == int(vuln_id))
            .first()
        )
        if not row or not row.artifact:
            raise VulnKbError("vulnerability or artifact not found", code="not_found")

        rel, file_path = _resolve_file(row.artifact, kind, path)
        try:
            text = file_path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            raise VulnKbError(f"read failed: {exc}", code="io_error") from exc

        total = len(text)
        offset = max(0, int(offset or 0))
        if offset > total:
            offset = total

        if full or max_chars == 0:
            chunk_size = HARD_CHUNK_MAX
        else:
            chunk_size = max(1, min(int(max_chars), HARD_CHUNK_MAX))

        end = min(total, offset + chunk_size)
        content = text[offset:end]
        truncated = end < total
        next_offset = end if truncated else None

        return {
            "vuln_id": row.id,
            "identifier": row.identifier,
            "kind": kind,
            "path": rel,
            "offset": offset,
            "next_offset": next_offset,
            "max_chars": chunk_size,
            "total_chars": total,
            "truncated": truncated,
            "content": content,
        }
    finally:
        if own_session:
            db.close()
