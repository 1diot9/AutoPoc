# AutoPoc 知识库（kb/）

可 git 提交的已完成漏洞产物目录。clone / pull 后启动服务会自动按 `identifier` **补缺导入**本地库；也可在设置页手动「同步仓库 kb/」或导入 zip。


## 目录布局

```text
kb/
  cve-2024-xxxx/           # slug = 小写 identifier
    meta.json              # 元数据（schema_version / mode / identifier / …）
    result.json            # reproduction_result=success, nuclei_result=hit
    report.md
    poc/                   # Python PoC 等
    nuclei/*.yaml
    exp/{组件名}/xxx.go + xxx.yml
  cs-42-1/                 # 闭源条目
    …同上…
    docs/                  # 任务上传的漏洞文档（贡献前请脱敏）
  README.md
```

## 准入条件

与流水线 `completed` 一致：

- 全套 `report.md` + 可运行 PoC + `nuclei/*.yaml` + Enten 配对 `.go`+`.yml`
- `result.json` 中 `reproduction_result=success`、`nuclei_result=hit`
- 闭源建议附带 `docs/`（缺文档仍可导入，但会告警）

**不纳入**：Docker 靶场、`live` 日志、本机绝对路径。

## CLI 直接使用（无需导入 app.db）

把本目录（或导出 zip 解压结果）与 [`tools/autopoc-kb/`](../tools/autopoc-kb/) 一起拷到任意有 Python 3 的机器：

```bash
# 默认读 ./kb；仓库根目录下可直接：
./scripts/autopoc-kb.sh list-components
./scripts/autopoc-kb.sh list-components -q spring
./scripts/autopoc-kb.sh search-vulns --component confluence
# 其他路径：./tools/autopoc-kb/autopoc-kb.sh --kb-dir /path/to/kb …
# 或：export AUTOPOC_KB_DIR=/path/to/kb
```

`--id` 可用 CVE identifier 或目录 slug。CLI **只读 kb 目录**，不依赖 AutoPoc backend / `app.db`。

## 贡献流程

1. 本机跑通漏洞至 `completed`
2. 漏洞列表 → **导出知识库**（全部已完成）或勾选后 **导出选中**；详情页也可单条导出
3. 解压得到 `kb/{slug}/…`，拷入本仓库 fork 的 `kb/`
4. 闭源请检查 `docs/` 与报告中无不可公开的敏感信息后再提交
5. 开 Pull Request

维护者合并后，其他用户 `git pull` 并重启（或设置页同步）即可入库。

## 与跨机器迁移的区别

| | 知识库 `kb/` | 跨机器迁移 tar.gz |
|--|-------------|------------------|
| 内容 | 已完成产物 + meta（可贡献） | 整库 `app.db` + `data/jobs/` |
| 用途 | 社区共享 / 种子 | 本机 ↔ 本机全量搬迁 |
| 去重 | 按 `identifier` | SQLite 行级合并 |
