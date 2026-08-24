from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ...models import DockerEnv, Vulnerability
from ..codex_runner import CodexResult, extract_json_objects
from ..crawler_service import SEVERITY_ORDER

# Codex commentary 死循环中止码（见 codex_runner._execute）
COMMENTARY_LOOP_EXIT_CODE = 125
_COMMENTARY_LOOP_TAG = "commentary死循环"


def commentary_loop_error_text(result: CodexResult, *, base: str | None = None) -> str:
    """为 phase_run / vuln.error 生成可识别的死循环标记（供自动模式强制新开）。"""
    reason = (getattr(result, "loop_reason", None) or "watchdog").strip() or "watchdog"
    tag = f"{_COMMENTARY_LOOP_TAG}（{reason}）"
    base_text = (base or "").strip()
    if base_text and _COMMENTARY_LOOP_TAG not in base_text:
        return f"{tag}；{base_text}"
    return tag if not base_text else base_text


def is_commentary_loop_failure(
    *,
    exit_code: int | None = None,
    error: str | None = None,
) -> bool:
    """根据 phase_run 的 exit_code / error 判定是否为 commentary 死循环失败。"""
    if exit_code == COMMENTARY_LOOP_EXIT_CODE:
        return True
    text = error or ""
    if _COMMENTARY_LOOP_TAG in text:
        return True
    lower = text.lower()
    return "commentary" in lower and ("loop" in lower or "死循环" in text)


def phase_exit_code(result: CodexResult) -> int | None:
    """落盘 phase_run.exit_code；死循环优先保留 125（即使 conclude 把 returncode 清 0）。"""
    if getattr(result, "loop_aborted", False):
        return COMMENTARY_LOOP_EXIT_CODE
    rc = getattr(result, "returncode", None)
    return int(rc) if rc is not None else None


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def snapshot_docker_env(env: DockerEnv | None) -> dict[str, Any]:
    """把 DockerEnv 列成 poc/env.json 用的平面字典。"""
    if env is None:
        return {}
    return {
        "image": env.image,
        "container_id": env.container_id,
        "container_name": env.container_name,
        "host_port": env.host_port,
        "container_port": env.container_port,
        "jdwp_host_port": env.jdwp_host_port,
        "jdwp_container_port": env.jdwp_container_port,
        "inspect_host_port": env.inspect_host_port,
        "inspect_container_port": env.inspect_container_port,
        "debugpy_host_port": env.debugpy_host_port,
        "debugpy_container_port": env.debugpy_container_port,
        "xdebug_client_port": env.xdebug_client_port,
        "runtime": env.runtime,
        "target_url": env.target_url,
        "status": env.status,
        "notes": env.compose_or_run_notes,
    }


_CVE_RE = re.compile(r"^CVE-(\d{4})-(\d+)$", re.IGNORECASE)
_CVE_FIND_RE = re.compile(r"CVE-\d{4}-\d+", re.IGNORECASE)


def normalize_vuln_identifier(identifier: str | None) -> str:
    """用于同任务内去重：大小写不敏感，空白裁剪。"""
    return (identifier or "").strip().upper() or "UNKNOWN"


_NAME_SAFE_RE = re.compile(r"[^a-z0-9]+")


def lab_name_slug(identifier: str | None, vuln_id: int | None = None) -> str:
    """Docker 名称用的短 slug：CVE → cve-2024-42681；其它 → 小写连字符；空则 v{id}。"""
    cve = extract_cve_id(identifier)
    raw = (cve or identifier or "").strip().lower()
    slug = _NAME_SAFE_RE.sub("-", raw).strip("-")
    if not slug:
        slug = f"v{vuln_id}" if vuln_id is not None else "lab"
    # Docker 名称宜短；保留前缀空间给 -mysql 等后缀
    return slug[:48].rstrip("-")


def lab_container_naming(identifier: str | None, vuln_id: int | None = None) -> dict[str, str]:
    """统一靶场容器命名约定，写入 vuln.json 供 docker 阶段强制使用。

    - 主服务：``autopoc-{slug}``
    - 附属：``autopoc-{slug}-{service}``（mysql / postgres / redis …）
    - compose project：``autopoc-{slug}``
    - Benchmark overlay 时前缀为 ``autopoc-bm{run8}-{slug}``，避免与生产靶场撞名
    """
    from ..benchmark_context import get_overlay

    slug = lab_name_slug(identifier, vuln_id)
    overlay = get_overlay()
    if overlay is not None and overlay.naming_prefix:
        prefix = f"{overlay.naming_prefix}-{slug}"
    else:
        prefix = f"autopoc-{slug}"
    return {
        "slug": slug,
        "prefix": prefix,
        "app": prefix,
        "sidecar_pattern": f"{prefix}-{{service}}",
        "compose_project": prefix,
    }


def has_docker_lab(env: Any) -> bool:
    """开源 PoC 前置：是否已有可用 Docker 靶场记录（不必此刻 running）。"""
    if env is None:
        return False
    if (getattr(env, "target_url", None) or "").strip():
        return True
    if (getattr(env, "container_id", None) or "").strip():
        return True
    if (getattr(env, "container_name", None) or "").strip():
        return True
    if getattr(env, "host_port", None) is not None:
        return True
    return False


OPENSOURCE_POC_REQUIRES_DOCKER_MSG = "开源漏洞须先构建 Docker 靶场，再编写 PoC"


def extract_cve_id(text: str | None) -> str | None:
    """从 identifier / 文本中提取首个 CVE-YYYY-NNNN，统一大写；无则返回 None。"""
    if not text:
        return None
    m = _CVE_FIND_RE.search(str(text).strip())
    return m.group(0).upper() if m else None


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


_POC_SETUP_NAMES = frozenset(
    {
        "vuln.json",
        "env.json",
        "result.json",
        "failure_reason.md",
        "memory_update.md",
        "memory_dir_path.txt",
        ".memory_candidate_ready.json",
        "memory_candidate.json",
        "logs",
        "_memory",
        "__pycache__",
    }
)


def is_poc_noise(path: Path) -> bool:
    """pipeline / codex 内部文件，不算 PoC 制品（含 .codex_last_message_*）。"""
    name = path.name
    if name in _POC_SETUP_NAMES:
        return True
    if name.startswith("."):
        return True
    if name.startswith("__") and name.endswith("__"):
        return True
    return False


def format_failure_reason_context(work: Path) -> str:
    """若阶段目录存在 failure_reason.md，以路径引用形式注入 prompt（不内联全文）。"""
    from ..paths import FAILURE_REASON_NAME, failure_reason_path

    path = failure_reason_path(work)
    if not path.is_file() or path.stat().st_size <= 0:
        return ""
    return (
        f"\n\n## Prior failure reason\n"
        f"A previous attempt recorded blockers in `{FAILURE_REASON_NAME}`. "
        f"Read that file and address those issues preferentially "
        f"(unless a User direction section overrides).\n"
    )


def ensure_failure_reason(
    work: Path,
    *,
    phase: str,
    summary: str,
    extra: str | None = None,
) -> Path:
    """
    确保 failure_reason.md 存在。
    conclude 应由 Codex 写入；若缺失则由 pipeline 用失败摘要兜底落盘，供后续接续引用。
    """
    from ..paths import failure_reason_path

    path = failure_reason_path(work)
    if path.is_file() and path.stat().st_size > 0:
        return path
    work.mkdir(parents=True, exist_ok=True)
    lines = [
        f"# {phase} phase failure reason",
        "",
        "## Summary",
        (summary or "unknown failure").strip() or "unknown failure",
        "",
    ]
    if (extra or "").strip():
        lines.extend(["## Notes", extra.strip(), ""])
    lines.extend(
        [
            "## Suggested next steps",
            "- Inspect existing artifacts and Docker/lab state before rebuilding.",
            "- Fix the blockers above; do not repeat the same failed approach blindly.",
            "",
            "_Auto-generated by AutoPoc pipeline because conclude did not write this file._",
            "",
        ]
    )
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def load_json_file(path: Path) -> dict[str, Any] | None:
    if not path.exists() or path.stat().st_size <= 0:
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return None
    return data if isinstance(data, dict) else None


def iter_poc_result_json_candidates(work: Path) -> list[Path]:
    """result.json 容错候选：poc/ 工作目录优先，其次漏洞根目录。"""
    candidates = [work / "result.json"]
    parent = work.parent / "result.json"
    if parent.resolve() != candidates[0].resolve():
        candidates.append(parent)
    return candidates


def find_poc_result_json(work: Path) -> Path | None:
    """
    定位可用的 result.json。
    多份并存时优先：含 success+hit → 含结果字段 → 修改时间更新。
    """
    found: list[tuple[Path, dict[str, Any]]] = []
    for path in iter_poc_result_json_candidates(work):
        meta = load_json_file(path)
        if meta is not None:
            found.append((path, meta))
    if not found:
        return None

    def score(item: tuple[Path, dict[str, Any]]) -> tuple[int, int, float]:
        path, meta = item
        repro = str(meta.get("reproduction_result") or "").strip().lower()
        nuclei = str(meta.get("nuclei_result") or "").strip().lower()
        complete = 1 if repro == "success" and nuclei == "hit" else 0
        has_keys = 1 if (repro or nuclei) else 0
        try:
            mtime = path.stat().st_mtime
        except OSError:
            mtime = 0.0
        return (complete, has_keys, mtime)

    return max(found, key=score)[0]


def load_poc_result_meta(work: Path) -> dict[str, Any]:
    """从容错路径加载 result.json；找不到则返回空 dict。"""
    path = find_poc_result_json(work)
    if path is None:
        return {}
    return load_json_file(path) or {}




def upsert_artifact_from_disk(
    vuln: Vulnerability,
    *,
    work: Path,
    report: Path,
    nuclei: Path,
    exp: Path,
    result_meta: dict[str, Any] | None = None,
):
    """
    按磁盘产物 upsert Artifact 行（路径 + result.json 字段）。
    docker 凭磁盘恢复 completed、kb 导入、poc 收尾等共用，避免「status=completed 但 artifact 为空」。
    """
    from ...models import Artifact

    meta = dict(result_meta) if result_meta is not None else load_poc_result_meta(work)
    artifact = vuln.artifact
    if artifact is None:
        artifact = Artifact(vulnerability_id=vuln.id)
        vuln.artifact = artifact

    artifact.report_path = str(report) if report.exists() else meta.get("report_path")
    artifact.poc_path = str(work)
    artifact.nuclei_path = str(nuclei) if nuclei.exists() else meta.get("nuclei_path")
    artifact.exp_path = (
        str(exp)
        if exp.exists() and any(exp.iterdir())
        else meta.get("exp_path")
    )
    artifact.reproduction_result = str(meta.get("reproduction_result") or "unknown")
    if meta.get("nuclei_result") is not None:
        artifact.nuclei_result = meta.get("nuclei_result")
    if meta.get("nuclei_output") is not None:
        artifact.nuclei_output = meta.get("nuclei_output")
    if meta.get("notes") is not None:
        artifact.notes = meta.get("notes")
    return artifact

def first_json_from_result(result: CodexResult, *required_keys: str) -> dict[str, Any]:
    """优先读 -o last_message / agent 正文，再扫 JSONL stdout。"""
    for text in (result.parse_text, result.stdout):
        if not text:
            continue
        for obj in extract_json_objects(text):
            if not required_keys or any(k in obj for k in required_keys):
                return obj
    return {}


def format_resume_instruction(instruction: str | None) -> str:
    """追加用户自然语言方向（接续或全新均可）；留空则返回空串。"""
    text = (instruction or "").strip()
    if not text:
        return ""
    return (
        "\n\n## User direction (priority)\n"
        "The operator provided the following natural-language direction for this run. "
        "Follow it preferentially while still completing the Goals above.\n\n"
        f"{text}\n"
    )


def poc_has_poc_files(work: Path) -> bool:
    """poc/ 下是否有真实脚本/载荷（排除预置文件与 .codex_* 等内部噪声）。"""
    if not work.exists():
        return False
    for p in work.iterdir():
        if is_poc_noise(p):
            continue
        if p.is_file() and p.stat().st_size > 0:
            return True
        if p.is_dir() and any(
            x.is_file() and not is_poc_noise(x)
            for x in p.rglob("*")
            if not any(part.startswith(".") for part in x.relative_to(p).parts)
        ):
            return True
    return False


def poc_has_nuclei_templates(nuclei: Path) -> bool:
    """nuclei/ 下是否有非空 YAML 模板。"""
    if not nuclei.exists():
        return False
    return any(
        p.is_file() and p.stat().st_size > 0 for p in nuclei.glob("*.y*ml")
    )


def poc_has_enten_pair(exp: Path) -> bool:
    """exp/ 下是否存在至少一对同名的 .go + .yml（支持 {app}/ 子目录或旧平铺）。"""
    from ..enten_exp import has_enten_pair

    return has_enten_pair(exp)


def poc_artifact_suite_complete(
    work: Path, report: Path, nuclei: Path, exp: Path | None = None
) -> bool:
    """磁盘上是否具备核心产物：report + poc + nuclei（Enten 为可选补产出，不计入）。"""
    del exp  # 兼容旧调用签名；不再要求 Enten
    if not (report.exists() and report.stat().st_size > 0):
        return False
    if not poc_has_poc_files(work):
        return False
    if not poc_has_nuclei_templates(nuclei):
        return False
    return True


def poc_is_completed(
    work: Path,
    report: Path,
    nuclei: Path,
    exp: Path | None,
    result_meta: dict[str, Any] | None,
) -> bool:
    """
    poc 阶段 completed 判定：
    核心 report/poc/nuclei，且 reproduction_result=success、nuclei_result=hit。
    Enten / 自定义产出由独立补跑阶段处理，不在此强制。
    """
    if not poc_artifact_suite_complete(work, report, nuclei, exp):
        return False
    meta = result_meta or {}
    if str(meta.get("reproduction_result") or "").strip().lower() != "success":
        return False
    if str(meta.get("nuclei_result") or "").strip().lower() != "hit":
        return False
    return True


def poc_incomplete_reason(
    work: Path,
    report: Path,
    nuclei: Path,
    exp: Path | None,
    result_meta: dict[str, Any] | None,
) -> str:
    """生成未达 completed 条件的简短原因（用于 vuln.error）。"""
    progress = assess_poc_progress(work, report, nuclei, exp, result_meta)
    parts: list[str] = []
    if progress["missing_artifacts"]:
        parts.append("缺少 " + "/".join(progress["missing_artifacts"]))
    if (
        find_poc_result_json(work) is None
        and progress["reproduction_result"] == "missing"
        and progress["nuclei_result"] == "missing"
    ):
        parts.append("缺少 result.json（poc/ 或漏洞根目录）")
    if progress["reproduction_result"] != "success":
        parts.append(
            f"reproduction_result={progress['reproduction_result']}（需要 success）"
        )
    if progress["nuclei_result"] != "hit":
        parts.append(f"nuclei_result={progress['nuclei_result']}（需要 hit）")
    return "；".join(parts)


# 接续 focus：先补产物 → 再复现 → 再 nuclei
_POC_RESUME_PROMPTS: dict[str, str] = {
    "artifacts": "poc_resume_artifacts.md",
    "reproduce": "poc_resume_reproduce.md",
    "nuclei": "poc_resume_nuclei.md",
}

_POC_CLOSED_RESUME_PROMPTS: dict[str, str] = {
    "artifacts": "poc_closed_resume_artifacts.md",
    "reproduce": "poc_closed_resume_reproduce.md",
    "nuclei": "poc_closed_resume_nuclei.md",
}


def assess_poc_progress(
    work: Path,
    report: Path,
    nuclei: Path,
    exp: Path | None = None,
    result_meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """接续前扫描产物落盘与 result.json 复现/nuclei 状态。"""
    has_report = report.exists() and report.stat().st_size > 0
    has_poc = poc_has_poc_files(work)
    has_nuclei = poc_has_nuclei_templates(nuclei)
    has_exp = poc_has_enten_pair(exp) if exp is not None else False
    missing: list[str] = []
    if not has_report:
        missing.append("report.md")
    if not has_poc:
        missing.append("poc")
    if not has_nuclei:
        missing.append("nuclei/*.yaml")

    meta = result_meta if result_meta is not None else load_poc_result_meta(work)
    result_path = find_poc_result_json(work)
    repro = str(meta.get("reproduction_result") or "").strip().lower() or "missing"
    nuclei_r = str(meta.get("nuclei_result") or "").strip().lower() or "missing"

    suite_complete = not missing
    if not suite_complete:
        focus = "artifacts"
    elif repro != "success":
        focus = "reproduce"
    else:
        # 产物齐全且复现已 success：接续重心转到 nuclei hit（含已 hit 的校验刷新）
        focus = "nuclei"

    return {
        "has_report": has_report,
        "has_poc": has_poc,
        "has_nuclei": has_nuclei,
        "has_exp": has_exp,
        "missing_artifacts": missing,
        "suite_complete": suite_complete,
        "result_json_path": str(result_path) if result_path else None,
        "reproduction_result": repro,
        "nuclei_result": nuclei_r,
        "focus": focus,
        "prompt_file": _POC_RESUME_PROMPTS[focus],
    }


def poc_has_prior_work(progress: dict[str, Any], work: Path) -> bool:
    """磁盘上是否已有可延续的 PoC 产物或失败记录（新开会话也可按缺口选提示词）。"""
    if any(
        progress.get(k)
        for k in ("has_report", "has_poc", "has_nuclei", "has_exp")
    ):
        return True
    if progress.get("result_json_path"):
        return True
    fr = work / "failure_reason.md"
    return fr.exists() and fr.stat().st_size > 0


def format_poc_progress_context(
    progress: dict[str, Any], *, fresh_session: bool = False
) -> str:
    """把启动前扫描结果注入 prompt，供 agent 按缺口推进（接续或新开均可）。"""
    def _yn(ok: bool) -> str:
        return "present" if ok else "MISSING"

    missing = progress.get("missing_artifacts") or []
    missing_line = ", ".join(missing) if missing else "(none)"
    result_path = progress.get("result_json_path") or "MISSING"
    focus = progress.get("focus") or "artifacts"
    focus_hint = {
        "artifacts": "Complete missing on-disk artifacts first (report / PoC / nuclei).",
        "reproduce": "Artifacts exist — re-run / fix reproduction until reproduction_result=success.",
        "nuclei": "Reproduction already success — get nuclei_result=hit (fix/self-test templates).",
    }.get(focus, "")

    session_note = ""
    if fresh_session:
        session_note = (
            "This is a **new** Codex session (not chat-resume). "
            "Prior conversational context is gone — rely on on-disk files "
            "(`report.md`, PoC, nuclei, `result.json`, `failure_reason.md`) "
            "and this scan; do not assume chat memory.\n\n"
        )

    return (
        "\n\n## Pipeline progress scan (authoritative at session start)\n"
        + session_note
        + "This inventory was scanned by the pipeline before this turn. "
        "Treat it as the starting point; only re-check files if you suspect drift.\n\n"
        "### Core artifacts on disk\n"
        f"- report.md: {_yn(bool(progress.get('has_report')))}\n"
        f"- poc scripts: {_yn(bool(progress.get('has_poc')))}\n"
        f"- nuclei/*.yaml: {_yn(bool(progress.get('has_nuclei')))}\n"
        f"- missing (required): {missing_line}\n"
        f"- exp (.go+.yml pair, optional): {_yn(bool(progress.get('has_exp')))}\n\n"
        "### result.json\n"
        f"- path: `{result_path}`\n"
        f"- reproduction_result: `{progress.get('reproduction_result')}` "
        "(need `success` for completed)\n"
        f"- nuclei_result: `{progress.get('nuclei_result')}` "
        "(need `hit` for completed)\n\n"
        f"### Focus for this turn: **{focus}**\n"
        f"{focus_hint}\n"
    )


def poc_resume_prompt_file(progress: dict[str, Any], *, closed: bool = False) -> str:
    """按完成度选择 focus 提示词文件名（接续与新开共用）。"""
    focus = str(progress.get("focus") or "artifacts")
    table = _POC_CLOSED_RESUME_PROMPTS if closed else _POC_RESUME_PROMPTS
    return table.get(focus, table["artifacts"])


def poc_has_real_outputs(work: Path, report: Path, nuclei: Path) -> bool:
    """兼容旧调用：是否存在任一真实制品（不等同于 completed）。"""
    if report.exists() and report.stat().st_size > 0:
        return True
    if poc_has_nuclei_templates(nuclei):
        return True
    if find_poc_result_json(work) is not None:
        return True
    return poc_has_poc_files(work)
