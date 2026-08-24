from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


ROOT_DIR = Path(__file__).resolve().parents[2]
DATA_DIR = ROOT_DIR / "data"
JOBS_DIR = DATA_DIR / "jobs"
DB_PATH = DATA_DIR / "app.db"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="AUTOPOC_", env_file=".env", extra="ignore")

    host: str = "127.0.0.1"
    port: int = 8000
    codex_bin: str = "codex"
    codex_model: str = ""
    # 可选：指向自定义 OpenAI 兼容端点（为空则用宿主 ~/.codex/config.toml）
    codex_base_url: str = ""
    codex_wire_api: str = "responses"  # responses | chat
    codex_env_key: str = "OPENAI_API_KEY"
    # wire_api=chat 时本地 Responses→Chat 透明代理（仅 127.0.0.1）
    wire_gateway_port: int = 18765
    wire_gateway_max_retries: int = 5
    wire_gateway_retry_base_seconds: float = 2.0
    wire_gateway_retry_max_seconds: float = 60.0
    codex_reasoning_effort: str = ""  # minimal|low|medium|high，空=不覆盖
    codex_timeout_discover: int = 1800
    codex_timeout_docker: int = 1800
    codex_timeout_poc: int = 3600
    codex_timeout_review: int = 900  # PoC/nuclei Reviewer 阶段
    codex_timeout_conclude: int = 1800  # 超时/失败后 resume 收尾
    # commentary 死循环看门狗（JSONL 流式检测）
    codex_loop_watchdog: bool = True
    codex_loop_max_think_tags: int = 20
    codex_loop_max_repeated_segments: int = 6
    # 0=关闭；探索阶段常有多条 agent_message 才写文件，默认不开以免误杀
    codex_loop_max_stale_agent_messages: int = 0
    codex_loop_max_near_duplicate_messages: int = 3
    max_concurrent_vuln_phases: int = 1
    default_container_memory: str = "1g"
    default_container_cpus: float = 1.0
    max_containers: int = 8
    # 自动模式：失败后最多重试次数（不含首次；无产出接续 / 有产出全新；commentary 死循环一律全新；用户中断不计入）
    auto_max_resumes: int = 2
    target_host: str = "127.0.0.1"
    bypass_codex_sandbox: bool = True
    skip_git_repo_check: bool = True
    # 网页一键复现：python PoC 执行超时（秒）
    poc_run_timeout: int = 120
    # Agent 漏洞库 MCP（HTTP 传输）
    kb_mcp_host: str = "127.0.0.1"
    kb_mcp_port: int = 8765
    kb_token: str = ""  # AUTOPOC_KB_TOKEN；非本机绑定时必填


settings = Settings()
DATA_DIR.mkdir(parents=True, exist_ok=True)
JOBS_DIR.mkdir(parents=True, exist_ok=True)
