from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ...models import Vulnerability
from ..codex_runner import CodexResult, extract_json_objects
from ..crawler_service import SEVERITY_ORDER


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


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
    """
    slug = lab_name_slug(identifier, vuln_id)
    prefix = f"autopoc-{slug}"
    return {
        "slug": slug,
        "prefix": prefix,
        "app": prefix,
        "sidecar_pattern": f"{prefix}-{{service}}",
        "compose_project": prefix,
    }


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


_POC_SETUP_NAMES = frozenset({"vuln.json", "env.json", "result.json", "logs", "__pycache__"})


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
    """接续时追加用户自然语言方向；留空则返回空串（直接接续）。"""
    text = (instruction or "").strip()
    if not text:
        return ""
    return (
        "\n\n## User direction (priority)\n"
        "The operator provided the following natural-language direction for this resume. "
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
    work: Path, report: Path, nuclei: Path, exp: Path
) -> bool:
    """磁盘上是否具备全套产物：report + poc + nuclei + Enten(.go+.yml)。"""
    if not (report.exists() and report.stat().st_size > 0):
        return False
    if not poc_has_poc_files(work):
        return False
    if not poc_has_nuclei_templates(nuclei):
        return False
    if not poc_has_enten_pair(exp):
        return False
    return True


def poc_is_completed(
    work: Path,
    report: Path,
    nuclei: Path,
    exp: Path,
    result_meta: dict[str, Any] | None,
) -> bool:
    """
    poc 阶段 completed 判定：
    全套 report/poc/nuclei/exp(.go+.yml)，且 reproduction_result=success、nuclei_result=hit。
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
    exp: Path,
    result_meta: dict[str, Any] | None,
) -> str:
    """生成未达 completed 条件的简短原因（用于 vuln.error）。"""
    missing: list[str] = []
    if not (report.exists() and report.stat().st_size > 0):
        missing.append("report.md")
    if not poc_has_poc_files(work):
        missing.append("poc")
    if not poc_has_nuclei_templates(nuclei):
        missing.append("nuclei/*.yaml")
    if not poc_has_enten_pair(exp):
        missing.append("exp(.go+.yml)")
    meta = result_meta or {}
    repro = str(meta.get("reproduction_result") or "").strip().lower() or "missing"
    nuclei_r = str(meta.get("nuclei_result") or "").strip().lower() or "missing"
    parts: list[str] = []
    if missing:
        parts.append("缺少 " + "/".join(missing))
    if find_poc_result_json(work) is None and repro == "missing" and nuclei_r == "missing":
        parts.append("缺少 result.json（poc/ 或漏洞根目录）")
    if repro != "success":
        parts.append(f"reproduction_result={repro}（需要 success）")
    if nuclei_r != "hit":
        parts.append(f"nuclei_result={nuclei_r}（需要 hit）")
    return "；".join(parts)


def poc_has_real_outputs(work: Path, report: Path, nuclei: Path) -> bool:
    """兼容旧调用：是否存在任一真实制品（不等同于 completed）。"""
    if report.exists() and report.stat().st_size > 0:
        return True
    if poc_has_nuclei_templates(nuclei):
        return True
    if find_poc_result_json(work) is not None:
        return True
    return poc_has_poc_files(work)
