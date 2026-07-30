"""AutoPoc 漏洞知识库 MCP：stdio + Streamable HTTP。

用法（在 backend/ 下，或设置 PYTHONPATH）：

  # 本机 Cursor / Codex（推荐用仓库 scripts 包装）
  #   Linux/macOS: ./scripts/vuln-kb-mcp.sh
  #   Windows:     scripts\\vuln-kb-mcp.cmd  或  .\\scripts\\vuln-kb-mcp.ps1
  python -m app.mcp.vuln_kb_server

  # 团队 HTTP（默认 127.0.0.1:8765，路径 /mcp）
  python -m app.mcp.vuln_kb_server --transport http \\
    --host 127.0.0.1 --port 8765

  # 局域网共享时务必设置 token，并避免无鉴权公网暴露
  AUTOPOC_KB_TOKEN=secret python -m app.mcp.vuln_kb_server \\
    --transport http --host 0.0.0.0 --port 8765
"""

from __future__ import annotations

import argparse
import json
import secrets
from typing import Annotated, Any
from urllib.parse import parse_qs

from mcp.server.fastmcp import FastMCP
from pydantic import Field
from starlette.types import ASGIApp, Receive, Scope, Send

from ..config import settings
from ..models import init_db
from ..services import vuln_kb
from ..services.vuln_kb import VulnKbError

INSTRUCTIONS = """\
AutoPoc vulnerability knowledge base (completed artifacts by default).

Query workflow:
1. search_vulns — find candidates (component / vuln_type / CVE / q)
2. get_vuln — metadata + relative file lists (no absolute paths)
3. list_artifact_files — list files under report|poc|nuclei|exp
4. get_artifact — read file text; use offset/next_offset for full content

PoC execution workflow (authorized targets / labs only):
1. get_poc_meta(vuln_id) — list runnable .py scripts, argparse params, suggested lab URL
2. run_poc(vuln_id, script=…, args={…}) — execute on this host; returns stdout/stderr/exit_code
   - Prefer filling `args` by parameter `name` from get_poc_meta
   - If parse_ok=false, pass raw CLI tokens via `extra_args` (e.g. ["-u", "http://…"])
   - Omit `script` to use default_script (exploit.py / poc.py / …)

Nuclei scan workflow (authorized targets / labs only):
1. search_vulns — pick candidates with nuclei templates (prefer limit≤10)
2. run_nuclei(vuln_ids=[…], target="http://…") — batch scan; max 10 template rules per call
   - If template_count would exceed 10, reduce vuln_ids and retry

Never rely on host filesystem paths. Always fetch content via get_artifact.
Do not copy historical PoCs verbatim as the current deliverable.
Only run PoCs / nuclei against targets you are authorized to test.
"""


def _json(data: Any) -> str:
    return json.dumps(data, ensure_ascii=False, indent=2)


def _err(exc: VulnKbError) -> str:
    return _json({"error": True, "code": exc.code, "message": exc.message})


def create_mcp(*, host: str, port: int) -> FastMCP:
    mcp = FastMCP(
        name="autopoc-vuln-kb",
        instructions=INSTRUCTIONS,
        host=host,
        port=port,
        streamable_http_path="/mcp",
        stateless_http=True,
    )

    @mcp.tool()
    def search_vulns(
        q: Annotated[
            str | None,
            Field(
                description="自由文本关键词，匹配 identifier / title / summary / component（模糊）",
            ),
        ] = None,
        component: Annotated[
            str | None,
            Field(description="受影响组件标签，如 activemq、lodash、jetty（模糊匹配）"),
        ] = None,
        vuln_type: Annotated[
            str | None,
            Field(
                description="漏洞类型精确匹配，如 rce、sqli、ssrf、deserialization、path_traversal",
            ),
        ] = None,
        severity: Annotated[
            str | None,
            Field(description="严重度，如 critical、high、medium、low（不区分大小写）"),
        ] = None,
        identifier: Annotated[
            str | None,
            Field(description="CVE 或其它编号，如 CVE-2021-44228（模糊匹配）"),
        ] = None,
        status: Annotated[
            str,
            Field(
                description="状态过滤；默认 completed。传 any 可查全部状态",
            ),
        ] = "completed",
        limit: Annotated[
            int,
            Field(description="返回条数上限，默认 10，最大 50", ge=1, le=50),
        ] = 10,
    ) -> str:
        """检索漏洞库条目，默认仅 completed。返回短摘要与产物布尔位。"""
        try:
            return _json(
                vuln_kb.search_vulns(
                    q=q,
                    component=component,
                    vuln_type=vuln_type,
                    severity=severity,
                    identifier=identifier,
                    status=status,
                    limit=limit,
                )
            )
        except VulnKbError as exc:
            return _err(exc)

    @mcp.tool()
    def get_vuln(
        vuln_id: Annotated[
            int | None,
            Field(description="漏洞库内部数字 ID（优先于 identifier）"),
        ] = None,
        identifier: Annotated[
            str | None,
            Field(description="CVE 等编号；未传 vuln_id 时按此查找（取最新一条）"),
        ] = None,
        include_files: Annotated[
            bool,
            Field(
                description="是否附带各产物相对路径文件清单（path/size/sha256），默认 true",
            ),
        ] = True,
    ) -> str:
        """获取单条漏洞元数据与相对路径产物清单（不含绝对路径）。须提供 vuln_id 或 identifier。"""
        try:
            return _json(
                vuln_kb.get_vuln(
                    vuln_id=vuln_id,
                    identifier=identifier,
                    include_files=include_files,
                )
            )
        except VulnKbError as exc:
            return _err(exc)

    @mcp.tool()
    def list_artifact_files(
        vuln_id: Annotated[
            int,
            Field(description="漏洞库内部数字 ID"),
        ],
        kind: Annotated[
            str,
            Field(description="产物类型：report | poc | nuclei | exp"),
        ],
    ) -> str:
        """列出指定漏洞某类产物下的相对文件路径（不含绝对路径）。"""
        try:
            return _json(
                vuln_kb.list_artifact_files(
                    vuln_id=vuln_id,
                    kind=kind,  # type: ignore[arg-type]
                )
            )
        except VulnKbError as exc:
            return _err(exc)

    @mcp.tool()
    def get_artifact(
        vuln_id: Annotated[
            int,
            Field(description="漏洞库内部数字 ID"),
        ],
        kind: Annotated[
            str,
            Field(description="产物类型：report | poc | nuclei | exp"),
        ],
        path: Annotated[
            str | None,
            Field(
                description="相对路径，如 exploit.py、report.md；多文件时必填（先 list_artifact_files / get_vuln）",
            ),
        ] = None,
        offset: Annotated[
            int,
            Field(description="字符偏移，用于分页续读；取上次返回的 next_offset", ge=0),
        ] = 0,
        max_chars: Annotated[
            int,
            Field(
                description="本次最多返回字符数，默认 30000；设为 0 表示按大块分页（仍受单次上限约束）",
                ge=0,
            ),
        ] = 30000,
        full: Annotated[
            bool,
            Field(
                description="true 时按更大分块读取（仍可能 truncated，需用 offset 继续）",
            ),
        ] = False,
    ) -> str:
        """读取产物文本。若 truncated=true，用 offset=next_offset 继续拉取全文。禁止依赖本机绝对路径。"""
        try:
            return _json(
                vuln_kb.get_artifact(
                    vuln_id=vuln_id,
                    kind=kind,  # type: ignore[arg-type]
                    path=path,
                    offset=offset,
                    max_chars=max_chars,
                    full=full,
                )
            )
        except VulnKbError as exc:
            return _err(exc)

    @mcp.tool()
    def get_poc_meta(
        vuln_id: Annotated[
            int,
            Field(description="漏洞库内部数字 ID"),
        ],
    ) -> str:
        """列出可运行的 Python PoC 脚本、argparse 参数元数据，以及靶场建议 URL（无绝对路径）。执行前先调此工具。"""
        try:
            return _json(vuln_kb.get_poc_meta(vuln_id=vuln_id))
        except VulnKbError as exc:
            return _err(exc)

    @mcp.tool()
    def run_poc(
        vuln_id: Annotated[
            int,
            Field(description="漏洞库内部数字 ID"),
        ],
        script: Annotated[
            str | None,
            Field(
                description="poc/ 下相对路径，如 exploit.py；省略则用 get_poc_meta.default_script",
            ),
        ] = None,
        args: Annotated[
            dict[str, Any] | None,
            Field(
                description=(
                    "按 get_poc_meta 中 args[].name 填写的参数字典，"
                    "如 {\"url\": \"http://127.0.0.1:8080\", \"cmd\": \"id\"}；"
                    "bool 用 true/false"
                ),
            ),
        ] = None,
        extra_args: Annotated[
            list[str] | None,
            Field(
                description=(
                    "追加原始 CLI 参数（parse_ok=false 或需透传时用），"
                    "如 [\"-u\", \"http://target:8080\"]；最多 64 项"
                ),
            ),
        ] = None,
        timeout: Annotated[
            int | None,
            Field(
                description="执行超时秒数，默认 AUTOPOC_POC_RUN_TIMEOUT（通常 120），范围 1–600",
                ge=1,
                le=600,
            ),
        ] = None,
        max_output_chars: Annotated[
            int,
            Field(
                description="stdout/stderr 各自最多返回字符数，默认 50000",
                ge=1000,
                le=200000,
            ),
        ] = 50000,
    ) -> str:
        """在本机执行漏洞库中的 Python PoC。仅对已授权目标使用；返回 command/stdout/stderr/exit_code。"""
        try:
            return _json(
                vuln_kb.run_poc(
                    vuln_id=vuln_id,
                    script=script,
                    args=args,
                    extra_args=extra_args,
                    timeout=timeout,
                    max_output_chars=max_output_chars,
                )
            )
        except VulnKbError as exc:
            return _err(exc)

    @mcp.tool()
    def run_nuclei(
        vuln_ids: Annotated[
            list[int],
            Field(
                description=(
                    "漏洞库 ID 列表（建议先 search_vulns）；"
                    f"最多 {vuln_kb.MAX_NUCLEI_RULES} 个，且展开后模板总数也不得超过该上限"
                ),
            ),
        ],
        target: Annotated[
            str,
            Field(
                description="扫描目标 URL/host；多目标时换行分隔",
            ),
        ],
        extra_flags: Annotated[
            str | None,
            Field(
                description="附加 nuclei CLI 参数（按空白拆分透传，勿含 shell 元字符），如 \"-rate-limit 50\"",
            ),
        ] = None,
        timeout: Annotated[
            int | None,
            Field(
                description="整批超时秒数，默认 300，范围 1–3600（按有模板的条目均分）",
                ge=1,
                le=3600,
            ),
        ] = None,
        max_output_chars: Annotated[
            int,
            Field(
                description="每条结果 output 最多返回字符数，默认 50000",
                ge=1000,
                le=200000,
            ),
        ] = 50000,
    ) -> str:
        """用库内 nuclei 模板批量扫描目标。单次最多 10 条模板规则；返回 hit_count 与每条结果。"""
        try:
            return _json(
                vuln_kb.run_nuclei(
                    vuln_ids=vuln_ids,
                    target=target,
                    extra_flags=extra_flags,
                    timeout=timeout,
                    max_output_chars=max_output_chars,
                )
            )
        except VulnKbError as exc:
            return _err(exc)

    return mcp


class _SharedTokenMiddleware:
    """简单共享密钥：Authorization: Bearer <token> 或 ?token=。"""

    def __init__(self, app: ASGIApp, token: str) -> None:
        self.app = app
        self.token = token

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = {k.decode().lower(): v.decode() for k, v in scope.get("headers") or []}
        auth = headers.get("authorization", "")
        provided: str | None = None
        if auth.lower().startswith("bearer "):
            provided = auth[7:].strip()
        if not provided:
            qs = parse_qs(scope.get("query_string", b"").decode())
            vals = qs.get("token") or qs.get("access_token")
            if vals:
                provided = vals[0]

        ok = bool(
            provided
            and len(provided) == len(self.token)
            and secrets.compare_digest(provided.encode("utf-8"), self.token.encode("utf-8"))
        )
        if not ok:
            body = b'{"error":"unauthorized","message":"missing or invalid token"}'
            await send(
                {
                    "type": "http.response.start",
                    "status": 401,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(body)).encode()),
                        (b"www-authenticate", b'Bearer realm="autopoc-vuln-kb"'),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": body})
            return

        await self.app(scope, receive, send)


def _is_loopback(host: str) -> bool:
    return host in {"127.0.0.1", "localhost", "::1", "[::1]"}


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="AutoPoc vulnerability knowledge base MCP")
    p.add_argument(
        "--transport",
        choices=("stdio", "http", "streamable-http", "sse"),
        default="stdio",
        help="stdio for local agents; http/streamable-http for team remote access",
    )
    p.add_argument("--host", default=settings.kb_mcp_host, help="HTTP bind host")
    p.add_argument("--port", type=int, default=settings.kb_mcp_port, help="HTTP bind port")
    p.add_argument(
        "--token",
        default=settings.kb_token or None,
        help="Shared Bearer token (or AUTOPOC_KB_TOKEN). Required when not binding loopback.",
    )
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    args = _parse_args(argv)
    init_db()

    transport = args.transport
    if transport == "http":
        transport = "streamable-http"

    mcp = create_mcp(host=args.host, port=args.port)

    if transport == "stdio":
        mcp.run(transport="stdio")
        return

    token = (args.token or "").strip()
    if not token and not _is_loopback(args.host):
        raise SystemExit(
            "Refusing to bind non-loopback HTTP without --token / AUTOPOC_KB_TOKEN"
        )

    import uvicorn

    app: ASGIApp = mcp.streamable_http_app() if transport == "streamable-http" else mcp.sse_app()
    if token:
        app = _SharedTokenMiddleware(app, token)

    print(
        f"autopoc-vuln-kb MCP listening on http://{args.host}:{args.port}/mcp "
        f"(transport={transport}, auth={'on' if token else 'off-loopback'})",
        flush=True,
    )
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")


if __name__ == "__main__":
    main()
