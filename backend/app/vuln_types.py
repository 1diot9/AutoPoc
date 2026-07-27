"""Vulnerability type taxonomy and severity inference."""

from __future__ import annotations

import re
from typing import Any

# Canonical type → severity
VULN_TYPE_SEVERITY: dict[str, str] = {
    # critical
    "rce": "critical",
    "ssti": "critical",
    "deserialization": "critical",
    "jndi_injection": "critical",
    "jdbc_attack": "critical",
    # high
    "file_read": "high",
    "file_upload": "high",
    "file_delete": "high",
    "auth_bypass": "high",
    "sqli": "high",
    "xxe": "high",
    "path_traversal": "high",
    # medium
    "ssrf": "medium",
    "privilege_escalation": "medium",
    # low
    "dos": "low",
    "xss": "low",
    "info_disclosure": "low",
    "other": "low",
}

ALLOWED_VULN_TYPES = frozenset(VULN_TYPE_SEVERITY)

VULN_TYPE_LABELS: dict[str, str] = {
    "rce": "RCE",
    "ssti": "SSTI",
    "deserialization": "反序列化",
    "jndi_injection": "JNDI注入",
    "jdbc_attack": "JDBC攻击",
    "file_read": "任意文件读取",
    "file_upload": "任意文件上传",
    "file_delete": "任意文件删除",
    "auth_bypass": "认证绕过",
    "sqli": "SQL注入",
    "xxe": "XXE",
    "path_traversal": "路径穿越",
    "ssrf": "SSRF",
    "privilege_escalation": "越权",
    "dos": "DoS",
    "xss": "XSS",
    "info_disclosure": "信息泄露",
    "other": "其他",
}

SEVERITY_LABELS: dict[str, str] = {
    "critical": "严重",
    "high": "高危",
    "medium": "中危",
    "low": "低危",
}

# Aliases / free-text → canonical type (longer / more specific first where needed)
_ALIAS_MAP: dict[str, str] = {
    # rce family
    "rce": "rce",
    "remote_code_execution": "rce",
    "remote code execution": "rce",
    "command_injection": "rce",
    "command injection": "rce",
    "code_injection": "rce",
    "code injection": "rce",
    "命令注入": "rce",
    "代码注入": "rce",
    "远程代码执行": "rce",
    # ssti family
    "ssti": "ssti",
    "template_injection": "ssti",
    "template injection": "ssti",
    "expression_injection": "ssti",
    "expression injection": "ssti",
    "el_injection": "ssti",
    "spel": "ssti",
    "ognl": "ssti",
    "表达式注入": "ssti",
    "模版注入": "ssti",
    "模板注入": "ssti",
    # deserialization
    "deserialization": "deserialization",
    "insecure_deserialization": "deserialization",
    "insecure deserialization": "deserialization",
    "反序列化": "deserialization",
    # jndi
    "jndi_injection": "jndi_injection",
    "jndi injection": "jndi_injection",
    "jndi": "jndi_injection",
    "jndi注入": "jndi_injection",
    # jdbc
    "jdbc_attack": "jdbc_attack",
    "jdbc attack": "jdbc_attack",
    "jdbc": "jdbc_attack",
    "jdbc攻击": "jdbc_attack",
    # file ops
    "file_read": "file_read",
    "arbitrary_file_read": "file_read",
    "arbitrary file read": "file_read",
    "任意文件读取": "file_read",
    "file_upload": "file_upload",
    "arbitrary_file_upload": "file_upload",
    "arbitrary file upload": "file_upload",
    "zipslip": "file_upload",
    "zip_slip": "file_upload",
    "zip slip": "file_upload",
    "任意文件上传": "file_upload",
    "file_delete": "file_delete",
    "arbitrary_file_delete": "file_delete",
    "arbitrary file delete": "file_delete",
    "任意文件删除": "file_delete",
    # auth
    "auth_bypass": "auth_bypass",
    "authentication_bypass": "auth_bypass",
    "authentication bypass": "auth_bypass",
    "认证绕过": "auth_bypass",
    "鉴权绕过": "auth_bypass",
    # sqli
    "sqli": "sqli",
    "sql_injection": "sqli",
    "sql injection": "sqli",
    "sql注入": "sqli",
    # xxe
    "xxe": "xxe",
    "xml_external_entity": "xxe",
    # path traversal
    "path_traversal": "path_traversal",
    "path traversal": "path_traversal",
    "directory_traversal": "path_traversal",
    "directory traversal": "path_traversal",
    "路径穿越": "path_traversal",
    "目录穿越": "path_traversal",
    # ssrf
    "ssrf": "ssrf",
    "server_side_request_forgery": "ssrf",
    # privilege escalation / IDOR
    "privilege_escalation": "privilege_escalation",
    "privilege escalation": "privilege_escalation",
    "idor": "privilege_escalation",
    "broken_access_control": "privilege_escalation",
    "越权": "privilege_escalation",
    "水平越权": "privilege_escalation",
    "垂直越权": "privilege_escalation",
    # dos
    "dos": "dos",
    "denial_of_service": "dos",
    "denial of service": "dos",
    "拒绝服务": "dos",
    # xss
    "xss": "xss",
    "cross_site_scripting": "xss",
    "cross-site scripting": "xss",
    # info disclosure
    "info_disclosure": "info_disclosure",
    "information_disclosure": "info_disclosure",
    "information disclosure": "info_disclosure",
    "信息泄露": "info_disclosure",
    "敏感信息泄露": "info_disclosure",
    # other
    "other": "other",
    "其他": "other",
    "unknown": "other",
}

# Ordered keyword rules for inferring type from free text (first match wins)
_INFER_RULES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"jndi", re.I), "jndi_injection"),
    (re.compile(r"jdbc", re.I), "jdbc_attack"),
    (re.compile(r"deserializ|反序列化", re.I), "deserialization"),
    (re.compile(r"ssti|template\s*injection|expression\s*injection|spel|ognl|表达式注入|模[板版]注入", re.I), "ssti"),
    (re.compile(r"\brce\b|remote\s*code\s*execution|command\s*injection|code\s*injection|命令注入|代码注入|远程代码执行", re.I), "rce"),
    (re.compile(r"\bxxe\b|xml\s*external\s*entity", re.I), "xxe"),
    (re.compile(r"sql\s*injection|\bsqli\b|sql注入", re.I), "sqli"),
    (re.compile(r"zip\s*slip|arbitrary\s*file\s*upload|file\s*upload|任意文件上传", re.I), "file_upload"),
    (re.compile(r"arbitrary\s*file\s*delete|file\s*delet|任意文件删除", re.I), "file_delete"),
    (re.compile(r"arbitrary\s*file\s*read|file\s*read|任意文件读取|local\s*file\s*inclusion|\blfi\b", re.I), "file_read"),
    (re.compile(r"path\s*traversal|directory\s*traversal|路径穿越|目录穿越", re.I), "path_traversal"),
    (re.compile(r"auth(entication)?\s*bypass|认证绕过|鉴权绕过", re.I), "auth_bypass"),
    (re.compile(r"\bssrf\b|server[- ]side\s*request\s*forgery", re.I), "ssrf"),
    (re.compile(r"privilege\s*escalation|\bidor\b|broken\s*access|越权", re.I), "privilege_escalation"),
    (re.compile(r"\bxss\b|cross[- ]site\s*scripting", re.I), "xss"),
    (re.compile(r"\bdos\b|denial\s*of\s*service|拒绝服务", re.I), "dos"),
    (re.compile(r"information\s*disclosure|info(rmation)?\s*leak|信息泄露", re.I), "info_disclosure"),
]


def normalize_vuln_type(raw: str | None) -> str:
    """Map free-form type string to a canonical allowed type; default other."""
    if not raw:
        return "other"
    s = str(raw).strip()
    if not s:
        return "other"
    key = s.lower().replace("-", "_")
    if key in ALLOWED_VULN_TYPES:
        return key
    if key in _ALIAS_MAP:
        return _ALIAS_MAP[key]
    lowered = s.lower()
    if lowered in _ALIAS_MAP:
        return _ALIAS_MAP[lowered]
    if s in _ALIAS_MAP:
        return _ALIAS_MAP[s]
    # soft match: collapse spaces/underscores
    compact = re.sub(r"[\s_\-]+", " ", lowered).strip()
    if compact in _ALIAS_MAP:
        return _ALIAS_MAP[compact]
    inferred = infer_vuln_type_from_text(s)
    return inferred


def severity_for_type(vuln_type: str) -> str:
    return VULN_TYPE_SEVERITY.get(normalize_vuln_type(vuln_type), "low")


def infer_vuln_type_from_text(*parts: str | None) -> str:
    text = " ".join(p for p in parts if p)
    if not text.strip():
        return "other"
    for pattern, vtype in _INFER_RULES:
        if pattern.search(text):
            return vtype
    return "other"


def resolve_vuln_type_and_severity(item: dict[str, Any]) -> tuple[str, str]:
    """
    Pick vuln_type from record (or infer from title/summary), then derive severity.
    Ignores any caller-provided severity.
    """
    raw_type = item.get("vuln_type") or item.get("type") or item.get("category")
    if raw_type:
        vtype = normalize_vuln_type(str(raw_type))
    else:
        vtype = infer_vuln_type_from_text(
            item.get("identifier"),
            item.get("title"),
            item.get("summary"),
        )
    return vtype, severity_for_type(vtype)


def prompt_type_enum() -> str:
    """Pipe-separated enum for prompts."""
    return "|".join(sorted(ALLOWED_VULN_TYPES, key=lambda t: list(VULN_TYPE_SEVERITY).index(t)))
