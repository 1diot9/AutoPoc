"""AutoPoc 漏洞知识库 MCP：stdio + Streamable HTTP。

用法（在 backend/ 下，或设置 PYTHONPATH）：

  # 本机 Cursor / Codex（推荐用仓库 scripts 包装）
  #   Linux/macOS: ./scripts/kb/vuln-kb-mcp.sh
  #   Windows:     scripts\\kb\\vuln-kb-mcp.cmd  或  .\\scripts\\kb\\vuln-kb-mcp.ps1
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
AutoPoc vulnerability knowledge base (completed artifacts only).

Role: after the target type/component is already known (fingerprinting is NOT this MCP),
look up related vulns, filter with nuclei templates, then read reports/PoCs to adapt
a deliverable for the real environment. Do not invent fingerprints here.

Workflow:
0. list_components — when the exact component label is unknown; optional q for fuzzy match
1. search_vulns — candidates by component / q (status fixed to completed; severity defaults to critical)
2. run_nuclei(vuln_ids, target) — starts background scan, returns job_id immediately
3. get_nuclei_result(job_id) — poll; while running returns only status=running; results only after done/failed (vuln identity + hit, no raw dump)
4. get_poc_meta(vuln_id) — list runnable .py scripts and CLI flags (flag/required/arg_type/help)
5. run_poc(vuln_id, args) — starts background PoC, returns job_id; args keys MUST be CLI flags
   (e.g. {"--url":"http://victim","--check":true}); only against authorized targets
6. get_poc_result(job_id) — poll; status=running|done|failed; then read command/exit_code/stdout/stderr
7. get_vuln / get_artifact — read hit entries' report & PoC when adapting a deliverable
8. Write an adapted PoC yourself; do not copy historical artifacts verbatim

Never rely on host filesystem paths. Always fetch content via get_artifact.
Only run nuclei / run_poc against targets you are authorized to test.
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
    def list_components(
        q: Annotated[
            str | None,
            Field(
                description="组件名模糊关键词（子串，不区分大小写）；省略则列出全部",
            ),
        ] = None,
        limit: Annotated[
            int,
            Field(
                description="返回条数上限；0 表示不截断（默认）",
                ge=0,
            ),
        ] = 0,
    ) -> str:
        """列出 completed 知识库中的不重复组件及条数；不知组件标签时先调用本工具。"""
        try:
            return _json(vuln_kb.list_components(q=q, limit=limit))
        except VulnKbError as exc:
            return _err(exc)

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
        severity: Annotated[
            str | None,
            Field(
                description=(
                    "严重度过滤：critical|high|medium|low，可逗号组合"
                    "（不区分大小写）；默认 critical"
                ),
            ),
        ] = "critical",
        limit: Annotated[
            int,
            Field(description="返回条数上限，默认 10，最大 50", ge=1, le=50),
        ] = 10,
    ) -> str:
        """检索漏洞库条目；固定 completed，严重度默认 critical。返回候选身份字段（不含 summary，详见 get_vuln）。"""
        try:
            return _json(
                vuln_kb.search_vulns(
                    q=q,
                    component=component,
                    severity=severity,
                    limit=limit,
                )
            )
        except VulnKbError as exc:
            return _err(exc)

    @mcp.tool()
    def get_vuln(
        vuln_id: Annotated[
            int,
            Field(description="漏洞库内部数字 ID（来自 search_vulns）"),
        ],
    ) -> str:
        """获取单条漏洞元数据与相对路径产物清单（不含绝对路径）。"""
        try:
            return _json(vuln_kb.get_vuln(vuln_id=vuln_id))
        except VulnKbError as exc:
            return _err(exc)

    @mcp.tool()
    def get_artifact(
        vuln_id: Annotated[
            int,
            Field(description="漏洞库内部数字 ID"),
        ],
        path: Annotated[
            str,
            Field(
                description=(
                    "相对路径（必填），如 report.md、cve_2025_7788.py；"
                    "先 get_vuln 看 files；跨 report/poc/nuclei/exp 唯一匹配"
                ),
            ),
        ],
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
        """按 path 读取产物文本（自动判定 kind）。若 truncated=true，用 offset=next_offset 续读。"""
        try:
            return _json(
                vuln_kb.get_artifact(
                    vuln_id=vuln_id,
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
            Field(description="漏洞库内部数字 ID（来自 search_vulns / nuclei hit）"),
        ],
    ) -> str:
        """列出可运行的 Python PoC 及精简 CLI 参数（flag/required/arg_type/help）。"""
        try:
            return _json(vuln_kb.get_poc_meta_mcp(vuln_id=vuln_id))
        except VulnKbError as exc:
            return _err(exc)

    @mcp.tool()
    def run_poc(
        vuln_id: Annotated[
            int,
            Field(description="漏洞库内部数字 ID"),
        ],
        args: Annotated[
            dict[str, Any],
            Field(
                description=(
                    "CLI flag 键值对象，键须以 - 开头且与 get_poc_meta 的 flag 一致；"
                    '如 {"--url":"http://victim:8080","--check":true}；'
                    "bool true 表示只传 flag；仅对已授权目标使用"
                ),
            ),
        ],
        script: Annotated[
            str | None,
            Field(description="相对 poc/ 的 .py 路径；省略则服务端选默认脚本"),
        ] = None,
        timeout: Annotated[
            int | None,
            Field(description="超时秒数，默认取服务配置，范围 1–600", ge=1, le=600),
        ] = None,
    ) -> str:
        """启动后台 PoC，立刻返回 job_id。用 get_poc_result 轮询；会在本机真实发起网络请求。"""
        try:
            return _json(
                vuln_kb.run_poc_mcp(
                    vuln_id=vuln_id,
                    args=args,
                    script=script,
                    timeout=timeout,
                )
            )
        except VulnKbError as exc:
            return _err(exc)

    @mcp.tool()
    def get_poc_result(
        job_id: Annotated[
            str,
            Field(description="run_poc 返回的 job_id"),
        ],
    ) -> str:
        """查询异步 PoC 任务。status=running|done|failed；完成后含 command/exit_code/stdout/stderr。"""
        try:
            return _json(vuln_kb.get_poc_result(job_id=job_id))
        except VulnKbError as exc:
            return _err(exc)

    @mcp.tool()
    def run_nuclei(
        vuln_ids: Annotated[
            list[int],
            Field(
                description=(
                    "漏洞库 ID 列表（建议先 search_vulns）；"
                    f"最多 {vuln_kb.MAX_NUCLEI_VULNS} 条漏洞（按条数，不按 yaml 模板数）"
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
    ) -> str:
        """启动后台 nuclei 扫描，立刻返回 job_id。用 get_nuclei_result 轮询。"""
        try:
            return _json(
                vuln_kb.run_nuclei(
                    vuln_ids=vuln_ids,
                    target=target,
                    extra_flags=extra_flags,
                    timeout=timeout,
                )
            )
        except VulnKbError as exc:
            return _err(exc)

    @mcp.tool()
    def get_nuclei_result(
        job_id: Annotated[
            str,
            Field(description="run_nuclei 返回的 job_id"),
        ],
    ) -> str:
        """查询异步 nuclei 任务。运行中仅返回 status=running；done|failed 时才含 results（vuln_id/identifier/title/hit）。"""
        try:
            return _json(vuln_kb.get_nuclei_result(job_id=job_id))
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
        help="传输方式：stdio（本机）/ http / streamable-http / sse（远程），默认 stdio",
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
