# scripts/

按用途分类的仓库辅助脚本（`.sh` / `.ps1` / `.cmd` 为各平台入口）。

| 目录 | 用途 |
|------|------|
| [`run/`](run/) | 启停与开发：前后端一键启动 / 停止 / 前台调试 |
| [`kb/`](kb/) | 知识库：合并种子 zip、漏洞库 MCP / CLI 转调 |
| [`metrics/`](metrics/) | 指标与统计：抽检、汇总、token 回填、按组件计数 |
| [`test/`](test/) | 轻量自检：API / DB smoke |

一次性数据修补：[`backfill_lab_dockerfiles.py`](backfill_lab_dockerfiles.py) 给只有 `env.json` 的靶场补 `FROM repo:tag` Dockerfile。

## run/ — 启停与开发

| 脚本 | 说明 |
|------|------|
| `start` | 后台启动前后端（默认绑定 `127.0.0.1`） |
| `stop` | 停止由 `start` 拉起的进程 |
| `dev-backend` | 后端前台调试（uvicorn） |
| `dev-frontend` | 前端前台调试（Vite） |

```bash
./scripts/run/start.sh
./scripts/run/start.sh --host 0.0.0.0
./scripts/run/stop.sh
./scripts/run/dev-backend.sh
./scripts/run/dev-frontend.sh
```

## kb/ — 知识库

| 脚本 | 说明 |
|------|------|
| `merge-kb` / `merge_kb.py` | 将导出 zip 按 identifier 补缺合并进 `autopoc-kb-completed.zip` |
| `test_merge_kb.py` | `merge_kb` 轻量单测 |
| `vuln-kb-mcp` | 启动 `autopoc-vuln-kb` MCP（stdio / HTTP） |
|                            |                                                              |

```bash
./scripts/kb/merge-kb.sh path/to/export.zip
./scripts/kb/vuln-kb-mcp.sh
```

## metrics/ — 指标与统计

| 脚本 | 说明 |
|------|------|
| `eval_baseline.py` | 抽检 completed 产物（启发式） |
| `eval_metrics.py` | 汇总 Reviewer / token 等实验指标 |
| `list_completed_by_component.py` | 按组件统计 completed 数量（Markdown 表） |
| `backfill_phase_tokens.py` | 从 live 事件回填 PhaseRun token |
| `backfill_observer_tokens.py` | 回填 / 校正 Observer token 口径 |

```bash
python scripts/metrics/eval_metrics.py
python scripts/metrics/list_completed_by_component.py
```

## test/ — 自检

| 脚本 | 说明 |
|------|------|
| `smoke_test.py` | API health + DB init + 可选 docker ping |

```bash
python scripts/test/smoke_test.py
```
