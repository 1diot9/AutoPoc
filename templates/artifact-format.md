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

## result.json（Codex 写入 poc 工作目录）

见 `backend/app/prompts/poc.md`。
