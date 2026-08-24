"""Codex MCP allowlist: per-runtime injection, disable the rest."""

from __future__ import annotations

from app.services.codex_mcp import (
    mcp_allowlist_for,
    mcp_config_overrides,
    merge_mcp_catalog,
    normalize_runtime,
    persist_runtime,
)


def test_normalize_runtime_aliases():
    assert normalize_runtime("PHP") == "php"
    assert normalize_runtime("node") == "nodejs"
    assert normalize_runtime("jvm") == "java"
    assert normalize_runtime("") is None


def test_allowlist_discover_is_empty():
    assert mcp_allowlist_for(phase="discover") == ()
    assert mcp_allowlist_for(phase="discover-ghsa", runtime="php") == ()


def test_allowlist_poc_php_includes_debug_not_java():
    names = mcp_allowlist_for(phase="poc", runtime="php")
    assert names == ("Php-debug-mcp",)
    assert "Java-debug-mcp" not in names
    assert "Node-debug-mcp" not in names


def test_allowlist_poc_java_includes_extras():
    names = mcp_allowlist_for(phase="poc", runtime="java")
    assert "Java-debug-mcp" in names
    assert "jndi-exp" in names
    assert "fastjson-toolkit-http" in names
    assert "Php-debug-mcp" not in names


def test_allowlist_docker_and_review_empty():
    assert mcp_allowlist_for(phase="docker", runtime="php") == ()
    assert mcp_allowlist_for(phase="review") == ()
    assert mcp_allowlist_for(phase="tools_builder") == ()


def test_allowlist_poc_without_debug_runtime_is_empty():
    assert mcp_allowlist_for(phase="poc", runtime=None) == ()
    assert mcp_allowlist_for(phase="poc", runtime="go") == ()
    assert mcp_allowlist_for(phase="poc", runtime="ruby") == ()
    assert mcp_allowlist_for(phase="poc", runtime="rust") == ()
    assert mcp_allowlist_for(phase="poc", runtime="dotnet") == ()
    assert normalize_runtime("go") is None
    assert normalize_runtime("golang") is None


def test_persist_runtime_keeps_unknown_slugs():
    assert persist_runtime("PHP") == "php"
    assert persist_runtime("Go") == "go"
    assert persist_runtime("  Ruby  ") == "ruby"
    assert persist_runtime("") is None
    assert persist_runtime(None) is None


def test_overrides_disable_non_allowlist_and_inject_missing():
    user = {
        "Java-debug-mcp": {"command": "bash", "args": ["/java.sh"]},
        "tscan": {"type": "http", "url": "http://127.0.0.1:8088/mcp"},
    }
    catalog = merge_mcp_catalog(
        user_servers=user,
        cursor_servers={
            "Php-debug-mcp": {
                "type": "stdio",
                "command": "node",
                "args": ["/php/dist/main.js"],
            }
        },
    )
    overrides = mcp_config_overrides(
        ("Php-debug-mcp",),
        user_servers=user,
        catalog=catalog,
    )
    text = "\n".join(overrides)
    assert 'mcp_servers.Java-debug-mcp.enabled=false' in text
    assert 'mcp_servers.tscan.enabled=false' in text
    assert 'mcp_servers.Php-debug-mcp.enabled=true' in text
    assert 'mcp_servers.Php-debug-mcp.command="node"' in text
    assert "/php/dist/main.js" in text
    assert "Java-debug-mcp.enabled=true" not in text


def test_overrides_enable_existing_without_reinjecting_command():
    user = {
        "Java-debug-mcp": {
            "command": "bash",
            "args": ["/java.sh"],
        }
    }
    overrides = mcp_config_overrides(
        ("Java-debug-mcp",),
        user_servers=user,
        catalog=user,
    )
    text = "\n".join(overrides)
    assert "mcp_servers.Java-debug-mcp.enabled=true" in text
    assert "command=" not in text
