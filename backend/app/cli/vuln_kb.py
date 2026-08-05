"""AutoPoc 漏洞知识库 CLI（app.db 模式）：检索 / 读产物 / Nuclei / PoC。

对齐 MCP autopoc-vuln-kb；读本机 data/app.db 中已入库的 completed。

用法（在 backend/ 下）：

  python -m app.cli search-vulns --component confluence
  python -m app.cli get-vuln --id 365
  python -m app.cli run-poc --id 365 -- --target http://x

可移植 kb/ 目录请用独立包：./tools/autopoc-kb/autopoc-kb.sh --kb-dir …（或 ./scripts/autopoc-kb.sh）

run-poc / run-nuclei 默认在本进程内等待完成。输出默认 JSON（stdout）。
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from typing import Any

from ..services import vuln_kb
from ..services.poc_runner import flag_args_to_argv
from ..services.vuln_kb import VulnKbError

DEFAULT_POLL_INTERVAL = 1.0


def _json(data: Any) -> str:
    return json.dumps(data, ensure_ascii=False, indent=2)


def _emit(data: Any) -> None:
    print(_json(data), flush=True)


def _err(exc: VulnKbError) -> int:
    _emit({"error": True, "code": exc.code, "message": exc.message})
    return 1


def _parse_ids(raw: str) -> list[int]:
    parts = [p.strip() for p in str(raw).replace(" ", ",").split(",") if p.strip()]
    if not parts:
        raise argparse.ArgumentTypeError("至少需要一个 vuln id")
    out: list[int] = []
    for p in parts:
        if not p.isdigit():
            raise argparse.ArgumentTypeError(f"vuln id 须为数字: {p!r}")
        out.append(int(p))
    return out


def _as_vuln_id(raw: str) -> int:
    s = str(raw).strip()
    if not s or not s.isdigit():
        raise VulnKbError(f"vuln id 须为数字: {raw!r}", code="bad_request")
    return int(s)


def _parse_args_json(raw: str | None) -> dict[str, Any]:
    if raw is None or not str(raw).strip():
        return {}
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise SystemExit(f"--args-json 不是合法 JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise SystemExit('--args-json 须为 JSON object，如 {"--url":"http://x"}')
    return data


def _argv_to_flag_args(argv: list[str]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    i = 0
    while i < len(argv):
        tok = argv[i]
        if not tok.startswith("-"):
            raise SystemExit(f"PoC 参数须以 - 开头的 flag：{tok!r}")
        if "=" in tok and not tok.startswith("-="):
            flag, _, val = tok.partition("=")
            out[flag] = val
            i += 1
            continue
        nxt = argv[i + 1] if i + 1 < len(argv) else None
        if nxt is None or nxt.startswith("-"):
            out[tok] = True
            i += 1
            continue
        out[tok] = nxt
        i += 2
    return out


def _wait_poc(job_id: str, *, poll_interval: float) -> dict[str, Any]:
    while True:
        result = vuln_kb.get_poc_result(job_id=job_id)
        status = str(result.get("status") or "")
        if status not in ("pending", "running"):
            return result
        time.sleep(max(0.1, poll_interval))


def _wait_nuclei(job_id: str, *, poll_interval: float) -> dict[str, Any]:
    while True:
        result = vuln_kb.get_nuclei_result(job_id=job_id)
        status = str(result.get("status") or "")
        if status not in ("pending", "running"):
            return result
        time.sleep(max(0.1, poll_interval))


def cmd_search_vulns(ns: argparse.Namespace) -> int:
    try:
        _emit(
            vuln_kb.search_vulns(
                q=ns.q,
                component=ns.component,
                severity=ns.severity,
                limit=ns.limit,
            )
        )
        return 0
    except VulnKbError as exc:
        return _err(exc)


def cmd_get_vuln(ns: argparse.Namespace) -> int:
    try:
        _emit(vuln_kb.get_vuln(vuln_id=_as_vuln_id(ns.id)))
        return 0
    except VulnKbError as exc:
        return _err(exc)


def cmd_get_artifact(ns: argparse.Namespace) -> int:
    try:
        data = vuln_kb.get_artifact(
            vuln_id=_as_vuln_id(ns.id),
            path=ns.path,
            offset=ns.offset,
            max_chars=ns.max_chars,
            full=ns.full,
        )
        if ns.raw:
            sys.stdout.write(str(data.get("content") or ""))
            if not str(data.get("content") or "").endswith("\n"):
                sys.stdout.write("\n")
            sys.stdout.flush()
            if data.get("truncated"):
                meta = {
                    "truncated": True,
                    "next_offset": data.get("next_offset"),
                    "total_chars": data.get("total_chars"),
                }
                print(_json(meta), file=sys.stderr, flush=True)
            return 0
        _emit(data)
        return 0
    except VulnKbError as exc:
        return _err(exc)


def cmd_get_poc_meta(ns: argparse.Namespace) -> int:
    try:
        _emit(vuln_kb.get_poc_meta_mcp(vuln_id=_as_vuln_id(ns.id)))
        return 0
    except VulnKbError as exc:
        return _err(exc)


def cmd_run_poc(ns: argparse.Namespace) -> int:
    flag_args = _parse_args_json(ns.args_json)
    if ns.poc_argv:
        flag_args = {**flag_args, **_argv_to_flag_args(list(ns.poc_argv))}
    if not flag_args:
        print(
            "run-poc 需要 PoC 参数：在 -- 后传 flag，或用 --args-json。"
            "例：run-poc --id 1 -- --url http://127.0.0.1:8080",
            file=sys.stderr,
        )
        return 2
    try:
        flag_args_to_argv(flag_args)
    except ValueError as exc:
        _emit({"error": True, "code": "bad_request", "message": str(exc)})
        return 1

    try:
        started = vuln_kb.run_poc_mcp(
            vuln_id=_as_vuln_id(ns.id),
            args=flag_args,
            script=ns.script,
            timeout=ns.timeout,
        )
        if ns.async_start:
            _emit(started)
            return 0
        job_id = str(started.get("job_id") or "")
        if not job_id:
            _emit(started)
            return 1
        result = _wait_poc(job_id, poll_interval=ns.poll_interval)
        _emit(result)
        status = str(result.get("status") or "")
        if status == "failed":
            return 1
        if status == "done" and result.get("exit_code") not in (0, None):
            return 1
        return 0
    except VulnKbError as exc:
        return _err(exc)


def cmd_get_poc_result(ns: argparse.Namespace) -> int:
    try:
        result = vuln_kb.get_poc_result(job_id=ns.job_id)
        _emit(result)
        return 0 if str(result.get("status") or "") != "failed" else 1
    except VulnKbError as exc:
        return _err(exc)


def cmd_run_nuclei(ns: argparse.Namespace) -> int:
    try:
        started = vuln_kb.run_nuclei(
            vuln_ids=list(ns.ids),
            target=ns.target,
            extra_flags=ns.extra_flags,
            timeout=ns.timeout,
        )
        if ns.async_start:
            _emit(started)
            return 0
        job_id = str(started.get("job_id") or "")
        if not job_id:
            _emit(started)
            return 1
        result = _wait_nuclei(job_id, poll_interval=ns.poll_interval)
        _emit(result)
        return 0 if str(result.get("status") or "") != "failed" else 1
    except VulnKbError as exc:
        return _err(exc)


def cmd_get_nuclei_result(ns: argparse.Namespace) -> int:
    try:
        result = vuln_kb.get_nuclei_result(job_id=ns.job_id)
        _emit(result)
        return 0 if str(result.get("status") or "") != "failed" else 1
    except VulnKbError as exc:
        return _err(exc)


_OVERVIEW = """\
AutoPoc 漏洞库 CLI（app.db 模式）
功能对齐 MCP autopoc-vuln-kb：检索 → Nuclei → PoC → 读产物。
不做指纹识别；run-poc / run-nuclei 仅对已授权目标使用。

数据源
  · 本机 data/app.db（completed 已入库）
  · 可移植 kb/ 请用：./tools/autopoc-kb/autopoc-kb.sh --kb-dir PATH …

推荐工作流
  1. search-vulns          找候选
  2. run-nuclei            对目标扫模板（默认等待完成）
  3. get-poc-meta          看可跑脚本与 CLI flag
  4. run-poc               按 flag 执行（默认等待完成）
  5. get-vuln / get-artifact  读报告与 PoC

示例
  python -m app.cli help
  python -m app.cli search-vulns --component confluence
  python -m app.cli get-vuln --id 365
  python -m app.cli run-poc --id 365 -- --target http://127.0.0.1:8090

说明
  · --id / --ids 须为数字数据库 id
  · 输出默认 JSON；业务错误也为 JSON，退出码非 0
  · 子命令详情：python -m app.cli help <command>
"""


def cmd_help(ns: argparse.Namespace) -> int:
    parser: argparse.ArgumentParser = ns._parser
    subparsers: dict[str, argparse.ArgumentParser] = ns._subparsers
    topic = (ns.topic or "").strip()
    if not topic:
        print(_OVERVIEW.rstrip(), flush=True)
        print(flush=True)
        parser.print_help()
        return 0
    sp = subparsers.get(topic)
    if sp is None:
        known = ", ".join(sorted(subparsers))
        print(f"未知命令: {topic!r}\n可用: {known}", file=sys.stderr)
        return 2
    sp.print_help()
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="autopoc-kb-db",
        description="AutoPoc 漏洞库 CLI（app.db）：知识检索与 PoC/Nuclei 利用",
        epilog=(
            "更多说明：python -m app.cli help\n"
            "可移植 kb/：./tools/autopoc-kb/autopoc-kb.sh --kb-dir PATH …"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = p.add_subparsers(dest="command", required=True)
    subparsers: dict[str, argparse.ArgumentParser] = {}

    def _add(name: str, **kwargs: Any) -> argparse.ArgumentParser:
        sp = sub.add_parser(name, **kwargs)
        subparsers[name] = sp
        return sp

    id_help = "漏洞数据库数字 id"

    sp = _add("help", help="显示总览或指定子命令帮助")
    sp.add_argument(
        "topic",
        nargs="?",
        default=None,
        help="子命令名，如 search-vulns、run-poc；省略则打印总览",
    )
    sp.set_defaults(func=cmd_help, _skip_db=True)

    sp = _add("search-vulns", help="检索漏洞（严重度默认 critical）")
    sp.add_argument("-q", "--q", default=None, help="关键词（identifier/title/summary/component）")
    sp.add_argument("-c", "--component", default=None, help="组件标签，模糊匹配")
    sp.add_argument(
        "-s",
        "--severity",
        default="critical",
        help="严重度，逗号分隔，默认 critical",
    )
    sp.add_argument("-n", "--limit", type=int, default=10, help="条数上限，默认 10，最大 50")
    sp.set_defaults(func=cmd_search_vulns)

    sp = _add("get-vuln", help="单条漏洞元数据与相对路径产物清单")
    sp.add_argument("--id", required=True, help=id_help)
    sp.set_defaults(func=cmd_get_vuln)

    sp = _add("get-artifact", help="按相对 path 读产物文本（可分页）")
    sp.add_argument("--id", required=True, help=id_help)
    sp.add_argument("--path", required=True, help="相对路径，如 report.md、cve_….py")
    sp.add_argument("--offset", type=int, default=0, help="字符偏移（续读用 next_offset）")
    sp.add_argument("--max-chars", type=int, default=30000, help="本次最多返回字符数")
    sp.add_argument("--full", action="store_true", help="按更大分块读取")
    sp.add_argument(
        "--raw",
        action="store_true",
        help="仅输出 content 到 stdout；截断元信息写 stderr",
    )
    sp.set_defaults(func=cmd_get_artifact)

    sp = _add("get-poc-meta", help="可运行 .py 与 CLI flag（flag/required/arg_type/help）")
    sp.add_argument("--id", required=True, help=id_help)
    sp.set_defaults(func=cmd_get_poc_meta)

    sp = _add(
        "run-poc",
        help="执行 PoC（默认等待完成）；仅对已授权目标使用",
    )
    sp.add_argument("--id", required=True, help=id_help)
    sp.add_argument("--script", default=None, help="相对 poc/ 的 .py；省略则选默认脚本")
    sp.add_argument("--timeout", type=int, default=None, help="超时秒数，1–600")
    sp.add_argument(
        "--args-json",
        default=None,
        help='MCP 风格 JSON，如 \'{"--url":"http://x","--check":true}\'',
    )
    sp.add_argument(
        "--async",
        dest="async_start",
        action="store_true",
        help="只启动并打印 job_id（须同进程内再用 get-poc-result；一般用默认等待）",
    )
    sp.add_argument(
        "--poll-interval",
        type=float,
        default=DEFAULT_POLL_INTERVAL,
        help=f"等待轮询间隔秒，默认 {DEFAULT_POLL_INTERVAL}",
    )
    sp.add_argument(
        "poc_argv",
        nargs=argparse.REMAINDER,
        help="PoC CLI：写在 -- 之后，如 -- --url http://x --check",
    )
    sp.set_defaults(func=cmd_run_poc)

    sp = _add(
        "get-poc-result",
        help="查询 PoC 异步任务（仅对本进程内 --async 启动的 job 有效）",
    )
    sp.add_argument("--job-id", required=True, help="run-poc --async 返回的 job_id")
    sp.set_defaults(func=cmd_get_poc_result)

    sp = _add(
        "run-nuclei",
        help="对候选漏洞跑 Nuclei（默认等待完成）；仅对已授权目标使用",
    )
    sp.add_argument(
        "--ids",
        type=_parse_ids,
        required=True,
        help=f"数字 id，逗号分隔，最多 {vuln_kb.MAX_NUCLEI_VULNS} 条",
    )
    sp.add_argument("--target", required=True, help="目标 URL/host；多目标换行需用引号")
    sp.add_argument(
        "--extra-flags",
        default=None,
        help='附加 nuclei 参数，如 "-rate-limit 50"',
    )
    sp.add_argument("--timeout", type=int, default=None, help="整批超时秒，默认 300，1–3600")
    sp.add_argument(
        "--async",
        dest="async_start",
        action="store_true",
        help="只启动并打印 job_id（须同进程内再用 get-nuclei-result）",
    )
    sp.add_argument(
        "--poll-interval",
        type=float,
        default=DEFAULT_POLL_INTERVAL,
        help=f"等待轮询间隔秒，默认 {DEFAULT_POLL_INTERVAL}",
    )
    sp.set_defaults(func=cmd_run_nuclei)

    sp = _add(
        "get-nuclei-result",
        help="查询 Nuclei 异步任务（仅对本进程内 --async 启动的 job 有效）",
    )
    sp.add_argument("--job-id", required=True, help="run-nuclei --async 返回的 job_id")
    sp.set_defaults(func=cmd_get_nuclei_result)

    p.set_defaults(_parser=p, _subparsers=subparsers)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    ns = parser.parse_args(argv)
    if getattr(ns, "poc_argv", None):
        if ns.poc_argv and ns.poc_argv[0] == "--":
            ns.poc_argv = ns.poc_argv[1:]

    if not getattr(ns, "_skip_db", False):
        from ..models import init_db

        init_db()

    return int(ns.func(ns))


if __name__ == "__main__":
    raise SystemExit(main())
