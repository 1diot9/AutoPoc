# AutoPoc kb-only CLI

可单独拷贝的漏洞知识库 CLI：只读可移植 `kb/`，功能对齐 MCP `autopoc-vuln-kb`。
**零第三方依赖**（Python 3 标准库；跑 Nuclei 需本机安装 `nuclei`）。

## 迁移到其他项目

拷贝本目录 + 知识库即可：

```text
your-project/
├── tools/autopoc-kb/     # 本目录整体
│   ├── autopoc_kb/
│   ├── autopoc-kb.sh
│   ├── autopoc-kb.cmd
│   └── autopoc-kb.ps1
└── kb/                   # 或任意路径的 kb 导出
    └── {slug}/meta.json + report.md + poc/ + nuclei/ + …
```

## 用法

`--kb-dir` 必填（或设 `AUTOPOC_KB_DIR`）：

```bash
./autopoc-kb.sh --kb-dir /path/to/kb help
./autopoc-kb.sh --kb-dir /path/to/kb search-vulns -c confluence
./autopoc-kb.sh --kb-dir /path/to/kb get-vuln --id CVE-2024-21683
./autopoc-kb.sh --kb-dir /path/to/kb get-artifact --id cve-2024-21683 --path report.md
./autopoc-kb.sh --kb-dir /path/to/kb get-poc-meta --id CVE-2024-21683
./autopoc-kb.sh --kb-dir /path/to/kb run-poc --id CVE-2024-21683 -- --target http://127.0.0.1:8090
./autopoc-kb.sh --kb-dir /path/to/kb run-nuclei --ids CVE-2024-21683 --target http://127.0.0.1:8090
```

也可：

```bash
export PYTHONPATH=/path/to/tools/autopoc-kb
python3 -m autopoc_kb --kb-dir /path/to/kb search-vulns -c confluence
```

`--id` / `--ids` 可用数字稳定 id、CVE identifier 或目录 slug。
`run-poc` / `run-nuclei` 默认在本进程等待完成；仅对已授权目标使用。

## 子命令（对齐 MCP）

| CLI | MCP |
|-----|-----|
| `search-vulns` | `search_vulns` |
| `get-vuln` | `get_vuln` |
| `get-artifact` | `get_artifact` |
| `get-poc-meta` | `get_poc_meta` |
| `run-poc` | `run_poc` + 轮询 |
| `get-poc-result` | `get_poc_result`（仅 `--async`） |
| `run-nuclei` | `run_nuclei` + 轮询 |
| `get-nuclei-result` | `get_nuclei_result`（仅 `--async`） |
| `help` | — |
