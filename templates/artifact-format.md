# AutoPoc v0.1 产物格式（以 CVE-2023-46604 ActiveMQ 为例）

## 语言要求

- `report.md`：**全文中文**（CVE/组件名等专有名词可保留英文）。
- PoC：**必须用 Python（`.py`）编写**；定位为**通用验证脚本**（见下节）；`-h` / `--help`、用户可见提示、代码注释、`README.md` **均用中文**；标识符可用英文。不要以 `.sh` / Go / Java / Node 等作为主 PoC 交付物（公开非 Python PoC 需改写为 Python）。
- Nuclei `info` 字段可不强制中文。

## report.md 结构

```markdown
# CVE-2023-46604 — Apache ActiveMQ OpenWire RCE

## 摘要
- 组件：Apache ActiveMQ
- 影响版本：5.18.0 之前部分版本（以公告为准）
- 类型：远程代码执行（OpenWire 反序列化）

## 环境
- 镜像：vulhub/activemq:5.17.3
- 靶场地址：http://127.0.0.1:8161
- OpenWire：61616
- JDWP：127.0.0.1:5005
- （Node 靶场则写 Inspect：127.0.0.1:9229，并注明可用 Node-debug-mcp）
- （Python 靶场则写 debugpy：127.0.0.1:5678，并注明可用 Python-debug-mcp / `debug_attach_tcp`）
- （PHP 靶场则写 Xdebug 反向连接：宿主机 127.0.0.1:9003，并注明可用 Php-debug-mcp / `debug_attach`；容器 `xdebug.client_host=host.docker.internal`）

## 复现步骤
1. 启动容器
2. 发送 OpenWire 恶意序列化载荷
3. 观察进程/文件/回连等证据

## 证据
- 命令执行输出 / 文件创建 / 调试断点

## 结论
- reproduction_result: success | fail | unknown
```

## poc/ 目录

**定位：通用验证脚本**（不是容器靶场专用脚本）。

| 产物 | 职责 |
|------|------|
| PoC（Python） | 对任意可达目标做漏洞存在性/可利用性验证；通过 CLI 传入目标 |
| 本地 Docker 靶场 | 仅作 AutoPoc 复现与自测环境；**不得**写进 PoC 逻辑依赖 |

```
poc/
  README.md              # 用法、目标参数、依赖（中文）
  {cve_id}.py            # 有 CVE 时：cve_{年}_{编号}.py，如 cve_2023_46604.py
  {组件名}_{描述}.py     # 无 CVE 时：如 activemq_jolokia_rce.py
  payload.bin            # 可选载荷文件
```

**PoC 主入口命名规则：**
- 有 CVE 编号：`cve_{年}_{编号}.py`，全小写下划线（如 `cve_2023_46604.py`）
- 无 CVE 编号：`{组件名}_{漏洞功能描述}.py`（如 `activemq_jolokia_rce.py`、`ghostcat.py`）
- **禁止** 通用无区分名：不得用 `exploit.py` / `poc.py` / `xxe_poc.py` / `poc_cve_xxx.py` / `cve_xxx_poc.py` 等
- 一个漏洞只有一个主入口 `.py`；辅助文件（payload、helper）可自由命名

约束：

- 主入口必须是可运行的 `.py`（优先标准库 + 少量依赖如 `requests`）。
- **目标由参数指定**（如 `-u` / `--url` / `--host` / `--port`），不得写死 `127.0.0.1`、容器名、`env.json` 路径、docker 卷路径等靶场细节。
- 不得依赖 `docker exec`、容器内路径、仅本机可解析的主机名等才能跑通。
- 可用本地靶场地址做联调与 README 示例，但脚本本身须可对任意同协议目标复用。
- `README.md` 至少包含：参数说明、前置条件、一条可执行示例（中文说明，形如 `python exploit.py -u http://TARGET:PORT ...`）。
- **临时 / scratch 文件**（下载、dump、中间产物等）写在同级 `../tmp/`（即 `data/jobs/{job_id}/vulns/{vuln_id}/tmp/`），不要写到 `/tmp` 或散落在 `poc/` 正式产物旁；随 PoC 交付的 payload 仍可放在 `poc/`。

## nuclei/*.yaml

**编写优先级（强制）：**
1. **先网络/本地搜索**是否已有公开可用的 Nuclei 规则（优先 [projectdiscovery/nuclei-templates](https://github.com/projectdiscovery/nuclei-templates)；其次本机 `nuclei -tl` / `~/nuclei-templates` 等缓存；也可参考其它可信公开源）。
2. 若找到合适模板：复制并**轻量适配**到本漏洞的 `nuclei/` 目录（路径、端口、matcher 与已确认 PoC 对齐；保留 `info.reference` / 原作者信息）。
3. **仅当**搜不到可用公开规则，或公开规则在靶场/授权目标上自测无法命中时，再根据已确认的 PoC 请求/响应**新建**规则。
4. 用 `nuclei` CLI 对靶场（或闭源任务的 `target_url`）自测；`nuclei_result=hit` 必须有真实命中证据。

**Nuclei 文件命名规则：**
- 有 CVE 编号：`{组件名}-{cve-id}.yaml`，全小写连字符（如 `activemq-cve-2023-46604.yaml`）
- 无 CVE 编号：`{组件名}-{漏洞描述}.yaml`（如 `n8n-python-sandbox-escape.yaml`）
- 一个漏洞多个 yaml 时加语义后缀：`activemq-cve-2023-46604-detect.yaml`、`activemq-cve-2023-46604-rce.yaml`
- **禁止** 全大写 CVE 号（`CVE-2023-46604.yaml` ❌）或无组件前缀（`ghostcat.yaml` ❌）

非 HTTP 服务优先 `tcp` 或官方支持的协议段，示例（检测 OpenWire 端口开放 + 产品指纹，非完整利用）：

```yaml
id: activemq-openwire-cve-2023-46604-env

info:
  name: ActiveMQ OpenWire Service Exposure (CVE-2023-46604 lab)
  author: autopoc
  severity: critical
  description: Detects exposed ActiveMQ OpenWire port in vulnerable lab builds.
  tags: activemq,cve,cve2023

tcp:
  - host:
      - "{{Hostname}}"
    port: 61616
    inputs:
      - data: "00000000"
    read-size: 1024
    matchers:
      - type: word
        words:
          - "ActiveMQ"
```

HTTP 管理台类漏洞使用 `http` 段；JDWP / Node Inspector / debugpy 仅作调试，一般不作为 Nuclei 主检测面。

## exp/ 目录（Enten 格式）

**深度利用**（相对 PoC）：不是 PoC 的 Go 翻译，而是面向实战的可组合攻击模块。产出 **一对一双文件**，放在组件子目录下（与 Enten `modules/exps/{app}/` 一致）：

```
exp/
  {组件名}/              # 与 info.app / AppName / 漏洞 component 对齐
    app.go               # 可选，const AppName
    {模块名}.go          # Info / Attacks / Execute + init
    {模块名}.yml         # 与 Go 字段对齐的前端表单
```

**Enten exp 模块文件命名规则（`.go` 与 `.yml` 文件名完全相同，只差扩展名）：**
- 有 CVE 编号：`{cve_id}.go`，全小写下划线（如 `cve_2023_46604.go`）
- 无 CVE 编号：`{漏洞功能描述}.go`（如 `python_sandbox_escape.go`、`form_ssti_rce.go`）
- 模块名应与 PoC 主入口名对齐（`cve_2023_46604.py` ↔ `cve_2023_46604.go`）
- **必须有组件子目录**，禁止平铺于 `exp/` 根目录

打包下载 zip 内路径为 `{组件名}/xxx.go` + `xxx.yml`（无多余 `exp/` 前缀），便于直接并入 Enten。

约束详见 `templates/enten-format.md`；骨架示例见 `templates/examples/enten/`。

- `info.name` / `attacks[].name` / `args[].key` 必须与 Go 一致
- `info.app` 与 Go `AppName`、目录名一致
- 至少含检测类攻击（如 `check`）+ 实际深度利用动作
- **代码执行类**（RCE / 反序列化 / SSTI / 表达式注入等）：必须提供可加载**自定义 base64 字节码/载荷**的攻击动作以实现任意代码执行；仅封装 `cmd=whoami` 不够

## result.json（Codex 写入）

见 `backend/app/prompts/poc.md`。

约定路径优先为 `poc/result.json`（Codex cwd）；pipeline 判定时也会容错识别漏洞根目录的 `result.json`。

## completed 判定（pipeline）

poc 阶段仅在同时满足以下条件时标为 `completed`，否则为 `failed`：

1. 磁盘核心产物：`report.md`、可运行 PoC、`nuclei/*.yaml`
2. `result.json.reproduction_result` = `success`（`poc/result.json` 或漏洞根目录 `result.json`）
3. `result.json.nuclei_result` = `hit`

Enten（`exp/{组件名}/` 配对 `.go`+`.yml`）与其它自定义产出为**可选补跑**，不计入默认 `completed`。

半成品（仅有部分脚本、无 report、nuclei miss、复现 fail/unknown 等）一律不算完成。
