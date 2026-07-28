# AutoPoc v0.1 产物格式（以 CVE-2023-46604 ActiveMQ 为例）

## 语言要求

- `report.md`：**全文中文**（CVE/组件名等专有名词可保留英文）。
- PoC：`-h` / `--help`、用户可见提示、代码注释、`README.md` **均用中文**；标识符可用英文。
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

```
poc/
  README.md          # 用法、目标端口、依赖（中文）
  exploit.py         # 或 poc.sh / 载荷文件（-help 与注释用中文）
  payload.bin        # 可选
```

`README.md` 至少包含：目标 URL/端口、前置条件、一条可执行命令（中文说明）。

## nuclei/*.yaml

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

HTTP 管理台类漏洞使用 `http` 段；JDWP 仅作调试，一般不作为 Nuclei 主检测面。

## exp/ 目录（Enten 格式）

与 PoC 重叠但利用更深，产出 **一对一双文件**（平铺，无 app 子目录）：

```
exp/
  app.go          # 可选，const AppName
  cve_xxxx.go     # Info / Attacks / Execute + init
  cve_xxxx.yml    # 与 Go 字段对齐的前端表单
```

约束详见 `templates/enten-format.md`；骨架示例见 `templates/examples/enten/`。

- `info.name` / `attacks[].name` / `args[].key` 必须与 Go 一致
- `info.app` 与 Go `AppName` 一致
- 至少含检测类攻击（如 `check`）+ 实际利用动作

## result.json（Codex 写入）

见 `backend/app/prompts/poc.md`。

约定路径优先为 `poc/result.json`（Codex cwd）；pipeline 判定时也会容错识别漏洞根目录的 `result.json`。

## completed 判定（pipeline）

poc 阶段仅在同时满足以下条件时标为 `completed`，否则为 `failed`：

1. 磁盘全套产物：`report.md`、可运行 PoC、`nuclei/*.yaml`、`exp/<module>.go` + `exp/<module>.yml`
2. `result.json.reproduction_result` = `success`（`poc/result.json` 或漏洞根目录 `result.json`）
3. `result.json.nuclei_result` = `hit`

半成品（仅有部分脚本、无 report、nuclei miss、复现 fail/unknown 等）一律不算完成。
