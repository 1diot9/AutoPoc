"""AutoPoc kb-only CLI：检索 / 读产物 / Nuclei / PoC（对齐 MCP autopoc-vuln-kb）。

用法：

  ./autopoc-kb.sh --kb-dir /path/to/kb search-vulns --component confluence
  export AUTOPOC_KB_DIR=/path/to/kb
  python3 -m autopoc_kb get-vuln --id CVE-2024-21683

run-poc / run-nuclei 默认在本进程内等待完成。输出默认 JSON（stdout）。
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from typing import Any

from . import store
from .errors import MAX_NUCLEI_VULNS, VulnKbError
from .poc import flag_args_to_argv

DEFAULT_POLL_INTERVAL = 1.0


def _json(data: Any) -> str:
    return json.dumps(data, ensure_ascii=False, indent=2)


def _emit(data: Any) -> None:
    print(_json(data), flush=True)


def _err(exc: VulnKbError) -> int:
    _emit({"error": True, "code": exc.code, "message": exc.message})
    return 1


def _parse_id_keys(raw: str) -> list[str]:
    parts = [p.strip() for p in str(raw).replace(" ", ",").split(",") if p.strip()]
    if not parts:
        raise argparse.ArgumentTypeError("至少需要一个 vuln id / identifier / slug")
    return parts


def _as_vuln_id(raw: str) -> str:
    s = str(raw).strip()
    if not s:
        raise VulnKbError("vuln id is required", code="bad_request")
    return s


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
        result = store.get_poc_result(job_id=job_id)
        status = str(result.get("status") or "")
        if status not in ("pending", "running"):
            return result
        time.sleep(max(0.1, poll_interval))


def _wait_nuclei(job_id: str, *, poll_interval: float) -> dict[str, Any]:
    while True:
        result = store.get_nuclei_result(job_id=job_id)
        status = str(result.get("status") or "")
        if status not in ("pending", "running"):
            return result
        time.sleep(max(0.1, poll_interval))


def cmd_search_vulns(ns: argparse.Namespace) -> int:
    try:
        _emit(
            store.search_vulns(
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
        _emit(store.get_vuln(vuln_id=_as_vuln_id(ns.id)))
        return 0
    except VulnKbError as exc:
        return _err(exc)


def cmd_get_artifact(ns: argparse.Namespace) -> int:
    try:
        data = store.get_artifact(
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
        _emit(store.get_poc_meta_mcp(vuln_id=_as_vuln_id(ns.id)))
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
            "例：run-poc --id CVE-xxx -- --url http://127.0.0.1:8080",
            file=sys.stderr,
        )
        return 2
    try:
        flag_args_to_argv(flag_args)
    except ValueError as exc:
        _emit({"error": True, "code": "bad_request", "message": str(exc)})
        return 1

    try:
        started = store.run_poc_mcp(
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
        result = store.get_poc_result(job_id=ns.job_id)
        _emit(result)
        return 0 if str(result.get("status") or "") != "failed" else 1
    except VulnKbError as exc:
        return _err(exc)


def cmd_run_nuclei(ns: argparse.Namespace) -> int:
    try:
        ids: list[str] = [_as_vuln_id(x) for x in ns.ids]
        started = store.run_nuclei(
            vuln_ids=ids,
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
        result = store.get_nuclei_result(job_id=ns.job_id)
        _emit(result)
        return 0 if str(result.get("status") or "") != "failed" else 1
    except VulnKbError as exc:
        return _err(exc)


_OVERVIEW = """\
AutoPoc 漏洞库 CLI（autopoc-kb，kb-only）
功能对齐 MCP autopoc-vuln-kb：检索 → Nuclei → PoC → 读产物。
不做指纹识别；run-poc / run-nuclei 仅对已授权目标使用。

数据源
  · --kb-dir PATH 或 AUTOPOC_KB_DIR：直接读可移植 kb/（标准库，无需 backend / app.db）

推荐工作流
  1. search-vulns          找候选
  2. run-nuclei            对目标扫模板（默认等待完成）
  3. get-poc-meta          看可跑脚本与 CLI flag
  4. run-poc               按 flag 执行（默认等待完成）
  5. get-vuln / get-artifact  读报告与 PoC

示例
  autopoc-kb --kb-dir ./kb help
  autopoc-kb --kb-dir ./kb search-vulns --component confluence
  autopoc-kb --kb-dir ./kb get-vuln --id CVE-2024-21683
  autopoc-kb --kb-dir ./kb get-artifact --id cve-2024-21683 --path report.md
  autopoc-kb --kb-dir ./kb run-poc --id CVE-2024-21683 -- --target http://127.0.0.1:8090

说明
  · --id / --ids 可用数字稳定 id、identifier 或目录 slug
  · 输出默认 JSON；业务错误也为 JSON，退出码非 0
  · 子命令详情：autopoc-kb help <command>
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
        prog="autopoc-kb",
        description="AutoPoc 漏洞库 CLI（kb-only）：知识检索与 PoC/Nuclei 利用",
        epilog=(
            "更多说明：autopoc-kb help\n"
            "示例：autopoc-kb --kb-dir /path/to/kb search-vulns -c confluence"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument(
        "--kb-dir",
        default=os.environ.get("AUTOPOC_KB_DIR") or None,
        help="可移植知识库目录（含 */meta.json）。也可设 AUTOPOC_KB_DIR",
    )
    sub = p.add_subparsers(dest="command", required=True)
    subparsers: dict[str, argparse.ArgumentParser] = {}

    def _add(name: str, **kwargs: Any) -> argparse.ArgumentParser:
        sp = sub.add_parser(name, **kwargs)
        subparsers[name] = sp
        return sp

    id_help = "漏洞 id / identifier / 目录 slug"

    sp = _add("help", help="显示总览或指定子命令帮助")
    sp.add_argument(
        "topic",
        nargs="?",
        default=None,
        help="子命令名，如 search-vulns、run-poc；省略则打印总览",
    )
    sp.set_defaults(func=cmd_help, _skip_bind=True)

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
        type=_parse_id_keys,
        required=True,
        help=f"id/identifier/slug，逗号分隔，最多 {MAX_NUCLEI_VULNS} 条",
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

    if not getattr(ns, "_skip_bind", False):
        kb_dir = (getattr(ns, "kb_dir", None) or "").strip() or None
        if not kb_dir:
            _emit(
                {
                    "error": True,
                    "code": "bad_request",
                    "message": "需要 --kb-dir PATH 或环境变量 AUTOPOC_KB_DIR",
                }
            )
            return 2
        try:
            store.bind(kb_dir)
        except VulnKbError as exc:
            return _err(exc)
    elif (getattr(ns, "kb_dir", None) or "").strip():
        # help 也可带 --kb-dir，忽略即可
        pass

    return int(ns.func(ns))


if __name__ == "__main__":
    raise SystemExit(main())
