# AutoPoc 知识库（kb/）

可 git 提交的已完成漏洞产物约定。社区贡献以仓库根 **`autopoc-kb-completed.zip`** 为种子包；clone / pull 后若本地库为空，启动服务会自动导入该 zip。也可在设置页手动「导入 zip」或「同步仓库 kb/」。


## 目录布局（zip 内 / 可选展开）

```text
kb/
  manifest.json            # 本次导出勾选了哪些部分（core 始终为 true）
  cve-2024-xxxx/           # slug = 小写 identifier
    meta.json              # 元数据（含 export_parts）
    result.json            # reproduction_result=success, nuclei_result=hit
    report.md
    poc/                   # Python PoC 等
    nuclei/*.yaml
    docker/                # 可选。开源靶场，须可一键重建：
                           #   env.json +（Dockerfile 或 compose 或 start.sh）
                           #   默认自建：FROM 公开基础镜像，RUN 钉版本/装调试；
                           #   env.json image 可以是构建后的 autopoc-{slug}，FROM 不行
                           #   不要 COPY 本机 jar/war（导出会去掉）
    exp/{组件名}/xxx.go + xxx.yml   # 可选
  cs-42-1/                 # 闭源条目
    …同上…
    docs/                  # 可选。任务上传的漏洞文档（贡献前请脱敏）
  README.md                # 本文件（仓库 kb/ 目录仅文档时亦可）
```

导出时可勾选部分：

| 部分 | zip 内容 | 导入后能恢复 |
|------|----------|----------------|
| **核心产物**（必选） | `meta.json` / `result.json` / `report.md` / `poc/` / `nuclei/` | 漏洞以 completed 入库；可查看报告、运行通用 PoC 与 Nuclei。不含靶场。 |
| Docker 靶场 | `docker/`（已排除 jar/war 及 >5MB 文件） | 可「启动靶场」按 Dockerfile 重建。不导出则导入后无法一键搭场，且不会覆盖本机已有 `docker/`。 |
| Enten exp | `exp/{组件}/` | 恢复 Enten 模块。不导出则保留本机已有 exp。 |
| 闭源文档 | `docs/` | 恢复任务文档。开源条目无此项。 |

## 准入条件

与流水线 `completed` 硬条件一致：

- `report.md` + 可运行 PoC + `nuclei/*.yaml`
- `result.json` 中 `reproduction_result=success`、`nuclei_result=hit`
- 闭源建议附带 `docs/`（缺文档仍可合并，但会告警）

**不纳入**：`live` 日志、本机 `container_id`、本机绝对路径、本机构建缓存（`.jar` / `.war` / 大体积 zip 等）。勾选 Docker 时开源条目附带 `docker/`。流水线在 docker 阶段会拒绝不可迁移配方（`FROM autopoc-*`、COPY 本机 jar 等）；通过后导入方可「启动靶场」重建。

## CLI 直接使用（无需导入 app.db）

把本目录（或导出 / 种子 zip 解压结果）与 [`autopoc-kb-cli/`](../autopoc-kb-cli/) 一起拷到任意有 Python 3 的机器：

```bash
# 默认读 ./kb；仓库根目录下可直接：
./autopoc-kb-cli/autopoc-kb.sh list-components
./autopoc-kb-cli/autopoc-kb.sh list-components -q spring
./autopoc-kb-cli/autopoc-kb.sh search-vulns --component confluence
# 其他路径：./autopoc-kb-cli/autopoc-kb.sh --kb-dir /path/to/kb …
# 或：export AUTOPOC_KB_DIR=/path/to/kb
```

`--id` 可用 CVE identifier 或目录 slug。CLI **只读 kb 目录**，不依赖 AutoPoc backend / `app.db`。
**`run-poc` / `run-nuclei` 立刻返回 `job_id`，须再 `get-poc-result` / `get-nuclei-result` 手动轮询**（见 [`autopoc-kb-cli/README.md`](../autopoc-kb-cli/README.md)）。

## 贡献流程

1. **打包**：本机跑通漏洞至 `completed` → 漏洞列表 **导出知识库**（全部 / 选中 / 详情单条），得到根为 `kb/{slug}/…` 的 zip
2. **合并**：在仓库 fork 根目录执行（以现有种子包为 base，按 `identifier` 补缺，默认不覆盖）：

   ```bash
   ./scripts/kb/merge-kb.sh path/to/your-export.zip
   # 预览：./scripts/kb/merge-kb.sh path/to/your-export.zip --dry-run
   # 机器可读：./scripts/kb/merge-kb.sh path/to/your-export.zip --json
   ```

   脚本会打印 **新增漏洞清单**（及跳过 / 失败统计），并更新仓库根 `autopoc-kb-completed.zip`。
3. **提 PR**：审阅新增清单；闭源请确认 `docs/` 与报告无不可公开敏感信息后，提交更新后的 `autopoc-kb-completed.zip` 开 Pull Request

维护者合并后，其他用户 `git pull`；空库首次启动会导入种子 zip，或在设置页手动导入 / 同步。

## 与跨机器迁移的区别

| | 知识库种子 zip / `kb/` | 跨机器迁移 tar.gz |
|--|----------------------|------------------|
| 内容 | 已完成产物 + meta（可贡献） | 整库 `app.db` + `data/jobs/` |
| 用途 | 社区共享 / 种子 | 本机 ↔ 本机全量搬迁 |
| 去重 | 按 `identifier` | SQLite 行级合并 |
