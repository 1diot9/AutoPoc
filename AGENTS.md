# AutoPoc — AI Agent 指引

本机单用户工具：发现可 Docker 复现的组件漏洞 → Docker 靶场 → 复现并产出报告 / PoC / Nuclei（可选补跑 Enten exp 与自定义单文件产物）。Java / Node.js / Python / PHP 走远程调试 MCP；其它语言依赖模型自身能力做基础搭场与复现。

---

## 项目结构

```
AutoPoc/
├── backend/                 # FastAPI + SQLite
│   └── app/
│       ├── api/             # 路由：jobs / vulns / auto / benchmark / docker / system / shell / kb / migration
│       ├── prompts/         # Codex 阶段提示词（*.md）
│       ├── services/
│       │   ├── pipeline/    # discover / docker / poc / auto / benchmark 编排
│       │   ├── benchmark_context.py  # 跑分独立开关 ContextVar（不改全局设置）
│       │   ├── benchmark_store.py    # 预设/队列/run 持久化
│       │   ├── codex_runner.py
│       │   ├── docker_service.py
│       │   ├── ghsa_service.py  # GHSA Advisories 拉取（NL discover 补漏）
│       │   ├── live_log.py
│       │   ├── paths.py     # data/ 路径约定
│       │   ├── kb_pack.py   # 可提交知识库打包 / 导入
│       │   └── vuln_kb.py   # Agent 漏洞库查询
│       ├── mcp/             # autopoc-vuln-kb MCP（stdio + HTTP）
│       ├── models.py
│       ├── schemas.py
│       └── config.py        # AUTOPOC_* 环境变量
├── frontend/                # React + Vite + shadcn/ui
├── templates/               # 产物格式说明与示例
│   ├── artifact-format.md   # report / poc / nuclei
│   ├── enten-format.md      # Enten exp（.go + .yml）
│   └── examples/enten/
├── tools/                   # Codex 复现用宿主侧辅助工具（可提交）
│   ├── java/                # JNDI/LDAP 等 Java 复现工具（如 JNDIInject jar）
│   └── discover/            # discover 补漏：GHSA 爬虫脚本（供 NL 第二轮 Codex 调用）
├── autopoc-kb-cli/          # 可移植 kb CLI（标准库，仅扫 kb/，对齐 MCP）
├── kb/                      # 可提交知识库种子（completed 产物；gitignore 不忽略）
│   └── {slug}/              # meta.json + report/poc/nuclei/exp/docker（闭源含 docs/）
├── data/                    # 运行时数据（勿提交敏感产物）
│   ├── app.db
│   ├── jobs/{job_id}/...
│   ├── auto/                # 全局自动模式摘要与事件
│   └── benchmark/           # 跑分：suites / queue / runs（隔离工作区与 Memory）
├── scripts/                 # 按用途分类：run / kb / metrics / test（见 scripts/README.md）
└── labs/                    # 本地靶场实验（gitignore）
```

---

## 流水线与产物

### 阶段

| 阶段 | 职责 | 主要产物 |
|------|------|----------|
| `discover` | 按任务收集/建档漏洞 | `data/jobs/{id}/discover/vulnerabilities.json` |
| `docker` | 为单漏洞搭最小靶场 | `vulns/{id}/docker/`、`env.json`、Dockerfile。**默认自建**：`FROM` 公开基础镜像，在同一文件里钉受影响版本并开调试，再 `build -t autopoc-{slug}`（该 tag 只写 `env.json` → `image`，禁止写进 FROM）。仅当公开 tag 已是漏洞版本且无需额外层时才单行 `FROM repo:tag`。**可移植硬门禁**：禁止 `FROM autopoc-*`、禁止 COPY 本机 jar/war；不通过则不能 `docker_ready`。导出不含镜像层 / 本机 jar/war，异机 `compose up --build` / `bash start.sh` / 详情页「启动」按 Dockerfile 重建 |
| `poc` | 复现并写产物 | `report.md`、`poc/`、`nuclei/`（Enten `exp/` 与自定义产物为可选补跑） |

**开源自然语言 discover（两轮）**：Pass1 Codex 自行检索写首版 `vulnerabilities.json` 并入库；成功后自动再启 Pass2（`phase=discover_ghsa`，新 session），Codex 调用 `tools/discover/ghsa_crawl.py`（GitHub Advisories，近 3 年，相对已有列表去重）→ 核验 → 合并追加。Pass2 失败不回滚 Pass1。闭源不变。

**开源任务**（`natural_language`）：创建只做 **discover**；`docker` / `poc` 由全局自动模式或漏洞详情手动触发。

**闭源任务**（`mode=closed_source`）：用户提供靶场 URL + 多份文档 + 可选提示词；Codex 判别并建档后，**任务内自动**对每条漏洞跑 `poc`（**无 docker / shell / 动态调试**）。正式 `identifier` 为系统生成的 `CS-{job_id}-{seq}`，用户可编辑 `aliases`。全局 `/auto` **排除**闭源漏洞。文档落在 `data/jobs/{id}/docs/`。

### 漏洞状态（含 Reviewer）

| status | 含义 |
|--------|------|
| `discovered` / `queued` / `docker_building` / `docker_ready` / `poc_running` | 流水线进行中 |
| `pending_review` | Worker 产物齐备，等待 Reviewer |
| `review_rejected` | 审核打回，等待 Worker 重跑（最多打回 `review_max_rejects` 次，默认 2，其后标记 `failed`） |
| `completed` / `failed` / `skipped` | 终态；知识库导出默认排除历史 `review_forced_pass` 条目 |

**Reviewer**：设置可开关；提示词 `backend/app/prompts/poc_review.md`；打回理由 `poc/review_feedback.md`。

**Tools Builder**：设置可开关（与 Reviewer 同级，非自动模式勾选）；漏洞 `completed` 后读 `tmp/`，在 `data/tools/{tool_name}/` 新建/演进 AI 宿主工具（与仓库 `tools/` 隔离）；提示词 `backend/app/prompts/tools_builder.md`。

**Docker Memory**：`data/memory/docker/{component}/` 下按组件存 Markdown；docker 开跑只注入文档名（`_memory/` 符号链接），Agent 按需读取；仅当本漏洞 docker **曾失败后最终成功** 时写入/更新（优先改已有文档，否则新建 `build.md`）。内容为**组件级**最快构建流程与注意点（**公开**镜像族 + Dockerfile 内安装/调试、初始化/license 陷阱、sidecar 顺序、日志路径、内存底线等）；用 `<affected-version>` / `autopoc-<slug>` 等占位符。**不得**写入 CVE/GHSA、本漏洞容器名/卷 ID/宿主端口、CVE 标签补丁镜像、「本机复用资产」清单，或把 `FROM autopoc-*` 写成最快路径（那些留在本漏洞 `env.json` / `failure_reason.md`）。Agent 读到旧 Memory 里的本机 tag 捷径时应忽略。

**PoC Memory v2**：`data/memory/poc/v2/{component}/entries/*.json` 下按组件存不可变、可筛选的诊断条目；poc 开跑仅将与当前组件、运行时、漏洞类型、验证版本匹配的最多 3 条复制到本轮私有 `_memory/` 视图并注入相对路径，Agent 必须先核验适用条件。仅在本漏洞曾失败/接续后成功时生成工作目录 `memory_candidate.json`；只有 **Reviewer 正常通过** 后 pipeline 才验证并原子发布。条目只含适用范围、无害验证信号、易错点和不适用条件；不得存 CVE 专属 payload/链、命令、端点或靶场假设。未知组件不共享 Memory。

**实验指标**：`data/metrics/events.jsonl`（含 docker / Worker / Reviewer / Tools Builder / Observer 的墙钟与 token）；抽检 `python scripts/metrics/eval_baseline.py`；汇总 `python scripts/metrics/eval_metrics.py`（含 `avg_tokens_*`，其中 `avg_tokens_observer` = 仅 Observer 独立 LLM；打断后 resume 计入 Worker）；设置中的 `metrics_cohort` 写入 auto summary。

### Benchmark 跑分

- **入口**：前端 `/benchmark`（`BenchmarkPage.tsx`）；API `/api/benchmark/*`。与全局自动模式**互斥**。启动时可勾选「跑分完开启自动模式」：队列/单次正常跑完后自动 `start_auto_pipeline`（默认严重度 critical/high/medium；用户点停止则不启动）。
- **预设**：人工从漏洞库选题保存为 suite（自定义名称与漏洞集合；同组件按选题顺序串行，不同组件可并行）。
- **队列**：每项 = 预设 + 独立开关（`docker_memory` / `poc_memory` / `reviewer` / `observer`）；**不 PATCH** 全局 `AppSettings`，经 `benchmark_context` ContextVar 覆盖生效。队列项**串行**跑完再下一项。
- **隔离**：每次跑分创建 `ComponentJob(mode=benchmark)` 并克隆漏洞元数据到空工作目录；原漏洞目录/状态/产物只读。容器名前缀 `autopoc-bm{run8}-`；产物与 Memory 落在 `data/benchmark/runs/{run_id}/`（`workspace/vulns/{clone_id}/`、`memory/`），经 `data/jobs/{job_id}.benchmark_run` 指针解析，不写正常 `data/jobs/{id}/` 实体目录。克隆漏洞从漏洞列表 / 自动模式 / kb 导出 / 任务列表中排除。
- **跑分前清镜像**：**每个队列项**开跑前删除该预设源漏洞对应镜像（`DockerEnv.image` / 源与历史 benchmark `env.json` 记录，以及 tag 含 CVE slug 的本地镜像），并清掉同 slug 的 `autopoc*` 残留容器，强制各项平等冷启动（非整队列只清一次）；mysql/postgres/redis 等无 slug 的官方底座跳过。
- **记录**：`data/benchmark/runs/{run_id}/`（manifest / summary / results / live.events / workspace / memory）；同一次队列启动共享 `batch_id`（含 `queue_index` / `queue_total`），结果页按批次合并，下拉切换不同开关组合对比；指标事件 `benchmark_vuln_done` / `benchmark_end`（耗时、token、失败原因：`docker_failed` / `poc_failed` / `review_reject` / `review_exhausted` / `review_forced_pass`（历史强制通过） / `commentary_loop` / `max_retries` / `cancelled`）。同组件串行以便私有 Memory 累积；不同组件可并行。每条漏洞结果含 `tokens_detail`（角色 worker/reviewer/observer 与阶段 docker/poc/review/observer 的 input/output/cached）；`totals` 汇总 `tokens_detail` + `failure_counts` + `failures_by_vuln`。
- **暂停 / 停止**：暂停会**立即取消**当前 Codex，落盘暂停快照（各漏洞已累计耗时 / token / session，写入 `summary.pauses` 与指标事件 `benchmark_pause`）；继续后中断阶段**接续同一 Codex session**（`benchmark_resume`）。停止同样取消 Codex 并结束本轮。`./stop.sh` 杀进程等同硬中断，未写完的 summary 可能停留在 `running`。

### 语言生态与动态调试

| 生态 | Discover 范围 | 靶场调试 | MCP |
|------|---------------|----------|-----|
| Java / JVM | JVM 库、Java 中间件 | JDWP（`jdwp_*`，常见 5005） | `Java-debug-mcp` |
| Node.js | npm 包、Node 中间件/框架 | `--inspect`（`inspect_*`，常见 9229） | `Node-debug-mcp` |
| Python | PyPI 包、Django/Flask/FastAPI 等 | debugpy（`debugpy_*`，常见 5678） | `Python-debug-mcp` |
| PHP | Composer/Packagist、ThinkPHP/Laravel 等 | Xdebug 3 反向连接（`xdebug_client_port`，常见 9003） | `Php-debug-mcp` |
| 其它（Go / Ruby / Rust / .NET / C/C++ 等） | 可 Docker 化的库、中间件、网络服务 | 不启用远程调试口 | 无 debug MCP；PoC 用 HTTP/TCP、`docker exec`、日志 |

- `env.json` 应写明 `runtime`：有调试 MCP 时必须为 `java` | `nodejs` | `python` | `php`；其它语言用短 slug（`go` / `ruby` / `rust` / `dotnet` / `c` / `cpp` 等），并按运行时填充对应调试端口（仅前四者）。
- **PHP / Xdebug**：调试器（`Php-debug-mcp` `debug_attach`）在**宿主机**监听；容器内 `xdebug.client_host=host.docker.internal`（Linux 可加 `host-gateway`）、`xdebug.client_port` 与 `env.json` → `xdebug_client_port` 一致。不要把该端口当成容器 publish 的 JDWP 式映射。
- **Codex MCP 注入**：每次 `codex exec` 用 `-c mcp_servers.*.enabled` 按阶段/运行时白名单注入，**不**把 `~/.codex/config.toml` 里其它 MCP 全量带进本次会话。定义优先读 Codex 配置，缺则 `~/.cursor/mcp.json`。仅开源 poc 按 `runtime` 注入对应 debug MCP（java/nodejs/python/php；Java 另含已配置的 `jndi-exp` / `fastjson-toolkit-http`）。discover / docker / review / Tools Builder / 补产出 / 闭源 poc / 未知 runtime **不注入 MCP**（含不注入 `autopoc-vuln-kb`）。
- **容器命名**（强制）：主服务 `autopoc-{slug}`，附属 `autopoc-{slug}-{service}`（如 `-mysql` / `-postgres`）；`slug` 优先为小写 CVE（`cve-2024-42681`），否则为 identifier 规范化结果。docker 阶段会把约定写入 `vuln.json` → `naming`。
- PoC 阶段：有匹配 debug MCP 时优先做动态分析（断点、调用栈、作用域、表达式求值）；Python 容器靶场优先 `debug_attach_tcp`；PHP 靶场用 `Php-debug-mcp` `debug_attach`（Xdebug 反向连接）。无 debug MCP 时不要空等调试器，用公开 PoC + 靶场 HTTP/TCP + 容器内观察完成复现。交付物仍是通用 Python PoC。
- **Java 宿主工具**（`tools/java/`）：JNDI / LDAP 回连等复现优先用仓库内工具（如 `JNDIInject-*.jar`），勿临时下载同类工具；提示词见 `poc.md` / `poc_resume_*.md`，流水线会注入该目录绝对路径。
- **Discover GHSA 脚本**（`tools/discover/ghsa_crawl.py`）：NL Pass2 由 Codex 调用；近 3 年 GitHub Advisories（默认 maven/npm/pip/composer/go/nuget/rubygems/rust），相对 `vulnerabilities.json` / `known_vulnerabilities.json` 去重，输出 `ghsa_new.json`。
- **漏洞库 MCP**（`autopoc-vuln-kb`）：定组件/类型后查 completed 知识库（**不做指纹**）；不知组件标签时先 `list_components`（可 `q` 模糊）→ `search_vulns`（固定 completed，严重度默认 critical）→ `run_nuclei`（后台扫描，立刻返回 job_id）→ `get_nuclei_result`（轮询；运行中仅 status=running，全部完成后才返回 results；模板由项目 PoC 阶段编写，MCP 不负责补覆盖）→ `get_poc_meta`（可运行脚本与 CLI flag）→ `run_poc`（后台执行，立刻返回 job_id；按 flag 键传参，仅授权目标）→ `get_poc_result`（轮询 stdout/stderr/exit_code）→ `get_vuln` / `get_artifact`（读报告与 PoC，自行适配）。stdio 本机 / HTTP 团队共用；**不要**用本机绝对路径 `Read`。启动：前端「设置 → 漏洞库 MCP」，或 `./scripts/kb/vuln-kb-mcp.sh`（Linux/macOS）/ `scripts\kb\vuln-kb-mcp.cmd`（Windows）；HTTP：`--transport http`，见 README。
- **漏洞库 CLI**（`autopoc-kb`）：与 MCP 同能力；**独立包** [`autopoc-kb-cli/`](autopoc-kb-cli/) 仅扫可移植 `kb/`（`--kb-dir` 默认 `./kb`，或 `AUTOPOC_KB_DIR`；零 backend / `app.db` 依赖）。子命令 `list-components` / `search-vulns` / `get-vuln` / `get-artifact` / `get-poc-meta` / `run-poc` / `get-poc-result` / `run-nuclei` / `get-nuclei-result`。**`run-poc` / `run-nuclei` 只返回 `job_id`，须手动 `get-*-result` 轮询**（可选 `--wait`）。入口：`./autopoc-kb-cli/autopoc-kb.sh`。仅对已授权目标使用。

### 漏洞目录布局

```
data/jobs/{job_id}/
  docs/            # 闭源任务上传文档
  discover/
  vulns/{vuln_id}/
    docker/          # env.json；Dockerfile（公开镜像也须落盘）；failure_reason.md（conclude 落盘，接续引用，completed 删除）
    poc/             # result.json；failure_reason.md（同上）
    nuclei/
    exp/             # Enten：{组件名}/xxx.go + xxx.yml
    tmp/             # docker / poc 阶段临时与 scratch（勿写 /tmp 或散落 poc/）
    tools_builder/   # Tools Builder 工作区（decision.json）；可选
    report.md
    live.events.jsonl
```

全局 AI 工具（与仓库 `tools/` 人工区隔离）：`data/tools/{tool_name}/` + `catalog.json`（含 `invoke_count`）。

### 产物语言（强制）

- `report.md`：**全文中文**（CVE/组件专有名词可保留英文）。
- PoC：**必须用 Python（`.py`）编写**；定位为**通用验证脚本**（CLI 指定目标，不绑定容器靶场 / 不写死本机地址）；`-h` / `--help`、用户可见提示、代码注释、`poc/README.md` **均用中文**；标识符可用英文。不要以 shell/Go/Java/Node 等作为主交付物。
- Nuclei `info` 字段可不强制中文；**编写顺序**：先搜公开可用规则（优先 projectdiscovery/nuclei-templates），适配落入 `nuclei/`；无可用公开规则再自建（见 `templates/artifact-format.md`）。
- 规范见 `templates/artifact-format.md`；提示词见 `backend/app/prompts/poc*.md`。

### Enten exp

- 一对一双文件：`exp/{组件名}/<module>.go` + `exp/{组件名}/<module>.yml`（可选 `app.go`）；`{组件名}` 与 `info.app` / `AppName` / 漏洞 `component` 对齐。
- **打包**：下载 zip 内为 `{组件名}/xxx.go` + `xxx.yml`（适配 Enten `modules/exps/`）。
- **定位**：深度利用（相对 PoC）。格式见 `templates/enten-format.md`，骨架见 `templates/examples/enten/`。
- **代码执行类**（RCE / 反序列化 / SSTI 等）：须通过加载自定义 base64 字节码/载荷等方式实现任意代码执行；不可仅封装固定命令。
- **可选补跑**：默认 `completed` **不要求** Enten；自动模式勾选「产出 Enten」后，对已 `completed` 但缺配对文件的漏洞开轻量 `enten` 阶段（不走 Reviewer）。

### 自定义单文件产出

- 设置中上传 JSON 模版（`name` / `ext` / `prompt` / 可选 `format_docs`），落盘 `data/custom_artifacts/{name}.json`。
- 产出路径固定：`{name}/{name}.{ext}`（相对漏洞根目录）；检测即「目录+文件非空」。
- 自动模式勾选已安装 `name` 后，对缺文件的已完成漏洞轻量补跑（不走 Reviewer）。

### poc 标 `completed` 的硬条件

磁盘上有核心 `report.md` + 可运行 PoC + `nuclei/*.yaml`，且 `result.json`（`poc/` 或漏洞根目录均可）中 `reproduction_result=success`、`nuclei_result=hit`。缺任一则标 `failed`（不因「部分产物」假成功）。Enten / 自定义产出不计入此硬条件。

修改产物约定时：**同步**更新 `templates/*.md` 与 `backend/app/prompts/poc*.md`（含 resume/conclude）。

---

## 自动模式

- **范围**：全局漏洞列表（非任务级），动态排队未 `completed` 的漏洞（严重度 → CVE 新鲜度）；运行中新增漏洞也会纳入，不锁定启动时快照。**启动时扫描**：`docker/` 的 Dockerfile/compose/`start.sh` 若 `FROM`/`image` 本机 `autopoc-*`，将 `completed` / `docker_ready` 标 `failed` 并写入 `failure_reason.md`，本轮自动重跑 docker（容器已在跑也不跳过；PoC 产物仍在，docker 成功后可恢复 `completed`）。**跳过**已在跑或待审的：`docker_building` / `poc_running` / `pending_review`，以及仍有 running `phase_run`（docker/poc/review）的条目，避免 PoC 写到一半被自动模式抢回去重开 docker。靶场：配方可迁移且容器已在跑则跳过构建；已停但 `docker/` 有可复用产物（`env.json` accepted / 镜像 / Dockerfile·compose，且 FROM 非 `autopoc-*`）时用 `lab_recreate` 拉起，**不**再跑 Codex docker；仅无产物、FROM 本机 tag 或复用失败才重开 docker 阶段。
- **严重度过滤**：启动时可勾选 `critical` / `high` / `medium` / `low`；默认只处理严重、高危、中危；写入 `summary.severities`，排队只纳入勾选级别。
- **可选补产出**：可勾选「产出 Enten」与已安装的自定义单文件模版名；对 `completed` 但缺对应产物的漏洞也会入队轻量补跑（不走 Reviewer）。Tools Builder 不由此勾选，而由设置 `tools_builder_enabled` 统一约束。
- **并发**：按设置 `max_concurrent_vuln_phases`（「并发阶段数」）并行处理多条漏洞；与手动 docker/poc 共用同一信号量。
- **入口**：前端 `/auto`（`AutoPage.tsx`），不是漏洞列表页内嵌面板。
- **API**：`/api/auto/start`（可选 body `{ severities, produce_enten, custom_names }`）、`/api/auto/stop`、`/api/auto/events`；状态含 `running` / `stopping`。
- **摘要**：`data/auto/summary.json`；事件：`data/auto/live.events.jsonl`。
- 停止时应取消活跃 Codex 进程；失败重试按 `AUTOPOC_AUTO_MAX_RESUMES`（默认 2）：每次尝试（含首次）均按磁盘判定——**无真实产物则接续**，**有产物则全新**；若上次因 **commentary 死循环** 失败则**一律全新**（全新仍按磁盘完成度注入 focus 提示词）。**用户中断（停止自动模式）不计入失败次数**，也不标 `skipped`。

---

## 前端开发规范

### 技术栈

| 工具 | 版本/说明 |
|------|-----------|
| 框架 | React 19 + TypeScript |
| 构建 | Vite 8 |
| UI 组件库 | **shadcn/ui**（style: base-nova） |
| 样式 | Tailwind CSS v4（CSS 变量主题） |
| 图标 | lucide-react |
| 路由 | react-router-dom v7 |

### 核心约束

1. **所有 UI 组件必须优先使用 shadcn/ui**，不得自行手写等价的按钮、输入框、卡片、表格、徽章等基础组件。
2. 添加新组件前先用 CLI 安装：
   ```bash
   cd frontend
   npx shadcn@latest add <component-name>
   ```
   安装后组件源码位于 `frontend/src/components/ui/`，可按需修改。
3. **禁止写裸 CSS class**（如 `.my-button { ... }`），样式统一用 Tailwind utility class 或修改 `src/index.css` 里的 CSS 变量。
4. **主题为暗色**，`index.css` 中 `:root` 已设为暗色变量，`<html>` 带有 `class="dark"`，不得在代码中强制切换为亮色。
5. 路径别名 `@/` 指向 `frontend/src/`，始终使用该别名而非相对路径跨目录引用。

### 目录约定

```
frontend/src/
├── api.ts                   # 所有 API 调用，集中在此文件
├── components/
│   ├── ui/                  # shadcn 组件（由 CLI 生成，不要手动新建）
│   ├── AppLayout.tsx        # 全局布局 + 导航
│   ├── VulnDetailPanel.tsx  # 漏洞详情（含 report/poc/nuclei/exp Tab）
│   ├── LiveLogPanel.tsx     # 实时日志
│   └── *.tsx                # 业务组件
├── pages/
│   ├── VulnsPage.tsx        # 漏洞列表（默认首页 /）
│   ├── AutoPage.tsx         # 全局自动模式
│   ├── BenchmarkPage.tsx    # Benchmark 跑分
│   ├── JobsPage.tsx         # 任务列表（开源收集 / 闭源添加）
│   ├── JobDetailPage.tsx
│   └── SettingsPage.tsx
├── lib/
│   ├── utils.ts             # shadcn cn() 工具
│   └── status.ts            # 状态 → 颜色映射工具
└── index.css                # 全局样式 & CSS 变量（shadcn 主题）
```

### 状态 Badge

统一使用 `src/components/StatusBadge.tsx` 渲染状态标签，不要在各页面内联重复实现。

### 新增页面步骤

1. 在 `frontend/src/pages/` 新建 `XxxPage.tsx`
2. 在 `frontend/src/App.tsx` 注册路由
3. 在 `frontend/src/components/AppLayout.tsx` 的 `NAV` 数组中加入导航项（如需展示在导航栏）

---

## 后端开发规范

- **栈**：FastAPI、SQLAlchemy、SQLite（`data/app.db`）、Pydantic Settings（前缀 `AUTOPOC_`）。
- **编排入口**：`backend/app/services/pipeline/`（`pipeline_manager`）；勿再新增单体 `pipeline.py`。
- **Codex**：`codex_runner.py` 统一拉起；支持 resume、conclude、`cancel_event` 取消；配合 `commentary_watchdog` 防死循环。
- **提示词**：阶段逻辑写在 `backend/app/prompts/`；改行为优先改 md，而不是把大段 prompt 内联进 Python。
- **路径**：一律经 `services/paths.py`，不要手写 `data/jobs/...` 字符串拼接。
- **API 分层**：路由在 `api/`，业务在 `services/`；对外 schema 放 `schemas.py`。
- **实时日志**：`live_log` + `*.events.jsonl`；前端用对应 events API 拉取。

### 常用提示词文件

| 文件 | 用途 |
|------|------|
| `discover_nl.md` | 自然语言发现 Pass1 |
| `discover.md` | 旧爬虫说明（历史任务 / 兼容） |
| `discover_ghsa.md` / `discover_ghsa_conclude.md` | NL Pass2：调用 GHSA 脚本补漏并合并 |
| `discover_closed.md` | 闭源文档判别建档 |
| `docker.md` | 搭靶场 |
| `poc.md` / `poc_closed.md` | 开源靶场 / 闭源外部目标复现与产物 |
| `poc_review.md` | Worker 交卷后 Reviewer 审核 PoC/nuclei |
| `*_resume.md` / `*_conclude.md` | 接续 / 强制收尾 |
| `poc_resume_artifacts.md` / `poc_resume_reproduce.md` / `poc_resume_nuclei.md` | PoC 按完成度选提示词（接续或新开有产物时）：先扫磁盘与 `result.json`（缺产物 → 复现未 success → nuclei 未 hit） |
| `hygiene.md` | 上下文卫生（勿读内部 log） |

---

## 知识库贡献（`kb/`）

- **贡献流程**：本机导出 zip → `./scripts/kb/merge-kb.sh <export.zip>` 合并进仓库根 `autopoc-kb-completed.zip`（stdout 打印新增漏洞清单；按 `identifier` 补缺，默认不覆盖）→ 审阅脱敏后 PR 该种子 zip。细则见 `docs/kb.md`。
- 条目布局：`kb/{slug}/`（`meta.json` + `result.json` + report/poc/nuclei；开源含 `docker/` 靶场；可选 exp；闭源另含 `docs/`）。
- 导出：漏洞列表「导出知识库」/ 选中 / 详情单条 → zip 根为 `kb/{slug}/`（API：`/api/vulns/download/completed` 等）。可勾选是否包含 docker 靶场、Enten exp、闭源 docs（核心 report/poc/nuclei 始终包含；不勾选 docker 可把 zip 从数百 MB 降到约十余 MB）。
- 本机入库：`POST /api/kb/import`（zip）、`POST /api/kb/sync-repo`（扫描仓库 `kb/`）；启动时补缺同步。按 `identifier` 去重，默认不覆盖已有 completed。
- **首次空库**：若 `vulnerabilities` 表为空且仓库根存在 `autopoc-kb-completed.zip`（与「导出知识库」同名），启动时自动导入一次；已有漏洞数据则跳过。
- 与 `/api/migration` 整库 tar.gz 分工：前者社区贡献，后者本机全量搬迁。

---

## Agent 改动原则

1. 保持前后端约定一致：改 API / schema 时同步 `frontend/src/api.ts`。
2. 改产物格式时同步 `templates/` 与 `prompts/poc*.md`。
3. 不要提交 `data/` 运行时状态、`.DS_Store`、本地 `labs/` 实验垃圾；**可以**提交脱敏后的 `kb/` 条目。
4. UI 文案与用户可见说明优先中文；与现有页面语气一致。
