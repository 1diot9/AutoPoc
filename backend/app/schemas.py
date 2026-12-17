from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator


class JobCreate(BaseModel):
    input: str = Field(min_length=1, max_length=8000)


class VulnAliasesUpdate(BaseModel):
    aliases: list[str] = Field(default_factory=list, max_length=32)

    @field_validator("aliases", mode="before")
    @classmethod
    def _coerce_aliases(cls, v: Any) -> list[str]:
        from .services.aliases import parse_aliases

        return parse_aliases(v)


class DockerEnvOut(BaseModel):
    id: int
    vulnerability_id: int
    image: str | None
    container_id: str | None
    container_name: str | None
    status: str
    host_port: int | None
    container_port: int | None
    jdwp_host_port: int | None
    jdwp_container_port: int | None
    inspect_host_port: int | None = None
    inspect_container_port: int | None = None
    debugpy_host_port: int | None = None
    debugpy_container_port: int | None = None
    xdebug_client_port: int | None = None
    runtime: str | None = None
    target_url: str | None
    memory_limit: str | None
    cpu_limit: float | None
    compose_or_run_notes: str | None

    model_config = {"from_attributes": True}


class ArtifactOut(BaseModel):
    id: int
    vulnerability_id: int
    report_path: str | None
    poc_path: str | None
    nuclei_path: str | None
    exp_path: str | None = None
    reproduction_result: str
    nuclei_result: str | None
    nuclei_output: str | None
    notes: str | None

    model_config = {"from_attributes": True}


class PhaseRunOut(BaseModel):
    id: int
    job_id: int | None
    vulnerability_id: int | None
    phase: str
    status: str
    codex_session: str | None
    log_path: str | None
    exit_code: int | None
    error: str | None
    tokens_input: int | None = None
    tokens_output: int | None = None
    tokens_cached: int | None = None
    tokens_total: int | None = None
    tokens_observer_input: int | None = None
    tokens_observer_output: int | None = None
    tokens_observer_cached: int | None = None
    tokens_observer_total: int | None = None
    started_at: datetime | None
    finished_at: datetime | None

    model_config = {"from_attributes": True}


class VulnerabilityOut(BaseModel):
    id: int
    job_id: int
    identifier: str
    title: str
    summary: str | None
    component: str | None = None
    vuln_type: str | None
    severity: str | None
    source_url: str | None
    affected_versions: str | None
    aliases: list[str] = []
    status: str
    error: str | None
    review_rounds: int = 0
    review_forced_pass: bool = False
    created_at: datetime
    updated_at: datetime
    docker_env: DockerEnvOut | None = None
    artifact: ArtifactOut | None = None
    phase_runs: list[PhaseRunOut] = []
    docker_session: str | None = None
    poc_session: str | None = None
    job_mode: str | None = None

    model_config = {"from_attributes": True}

    @field_validator("aliases", mode="before")
    @classmethod
    def _coerce_aliases(cls, v: Any) -> list[str]:
        from .services.aliases import parse_aliases

        return parse_aliases(v)


class VulnerabilityListOut(BaseModel):
    """侧栏 / 自动模式等列表视图用的轻量漏洞摘要，不含 phase_runs / session 扫描。"""

    id: int
    job_id: int
    identifier: str
    title: str
    summary: str | None = None
    component: str | None = None
    vuln_type: str | None
    severity: str | None
    aliases: list[str] = []
    status: str
    updated_at: datetime
    target_url: str | None = None
    runtime: str | None = None
    job_mode: str | None = None
    review_forced_pass: bool = False

    model_config = {"from_attributes": True}


class JobOut(BaseModel):
    id: int
    component: str
    mode: str
    input_text: str | None
    target_url: str | None = None
    status: str
    error: str | None
    created_at: datetime
    updated_at: datetime
    vulnerabilities: list[VulnerabilityOut] = []
    phase_runs: list[PhaseRunOut] = []
    discover_session: str | None = None
    docs: list[str] = []

    model_config = {"from_attributes": True}


class JobListOut(BaseModel):
    id: int
    component: str
    mode: str
    input_text: str | None
    target_url: str | None = None
    status: str
    error: str | None
    created_at: datetime
    updated_at: datetime
    vuln_count: int = 0

    model_config = {"from_attributes": True}


class JobDocsOut(BaseModel):
    files: list[str] = []


AUTO_SEVERITIES = ("critical", "high", "medium", "low")
DEFAULT_AUTO_SEVERITIES = ("critical", "high", "medium")


class AutoStartIn(BaseModel):
    """启动全局自动模式：按勾选严重度过滤待处理漏洞；可选补产出。"""

    severities: list[str] = Field(
        default_factory=lambda: list(DEFAULT_AUTO_SEVERITIES)
    )
    produce_enten: bool = False
    custom_names: list[str] = Field(default_factory=list)


class AutoStatusOut(BaseModel):
    """全局自动模式状态（面向整份漏洞列表，不绑定单个任务）。"""

    running: bool
    stopping: bool = False
    summary: dict[str, Any] | None = None


class CustomArtifactFormatDoc(BaseModel):
    title: str
    body: str


class CustomArtifactOut(BaseModel):
    name: str
    version: int = 1
    ext: str
    prompt: str
    format_docs: list[CustomArtifactFormatDoc] = []


class CustomArtifactValidateIn(BaseModel):
    """粘贴完整 JSON 文本或对象进行校验。"""

    text: str | None = None
    data: dict[str, Any] | None = None


class CustomArtifactValidateOut(BaseModel):
    ok: bool
    template: CustomArtifactOut | None = None
    error: str | None = None


class AutoCompletedEntryOut(BaseModel):
    identifier: str
    docker: bool = False
    poc: bool = False
    at: str | None = None


class AutoCompletedListOut(BaseModel):
    total: int
    offset: int
    limit: int
    docker_done: int = 0
    poc_done: int = 0
    items: list[AutoCompletedEntryOut] = []


class LlmProviderOut(BaseModel):
    id: str
    name: str
    base_url: str = ""
    wire_api: str = "responses"
    env_key: str = "OPENAI_API_KEY"
    api_key_set: bool = False


class LlmProviderIn(BaseModel):
    id: str
    name: str
    base_url: str = ""
    wire_api: str = "responses"
    env_key: str = "OPENAI_API_KEY"
    # None / 省略 = 保留原值；"" = 清除；非空 = 写入
    api_key: str | None = None


class LlmRoleAssignment(BaseModel):
    provider_id: str = ""
    model: str = ""
    reasoning_effort: str = ""


class LlmListModelsRequest(BaseModel):
    provider_id: str = ""
    # 草稿覆盖（未保存的 Provider 编辑也可拉取）
    base_url: str | None = None
    env_key: str | None = None
    # None = 用库内密钥；"" = 仅环境变量
    api_key: str | None = None


class LlmListModelsOut(BaseModel):
    models: list[str]
    source: str = ""
    count: int = 0


class LlmTestRequest(BaseModel):
    provider_id: str = ""
    base_url: str | None = None
    env_key: str | None = None
    api_key: str | None = None
    wire_api: str | None = None
    # 角色绑定的模型列表；非空则在 /models 成功后逐一探测
    models: list[str] = []
    # 兼容旧字段：并入 models
    model: str | None = None


class LlmTestProbeResult(BaseModel):
    model: str
    ok: bool
    message: str = ""
    probe: str = ""  # chat | responses


class LlmTestOut(BaseModel):
    ok: bool
    latency_ms: int = 0
    message: str = ""
    models_url: str = ""
    model_count: int | None = None
    has_api_key: bool = False
    probe: str = "models"  # models | chat | responses | mixed
    probe_results: list[LlmTestProbeResult] = []


class SettingsOut(BaseModel):
    max_concurrent_vuln_phases: int
    default_container_memory: str
    default_container_cpus: float
    max_containers: int
    kb_mcp_host: str = "127.0.0.1"
    kb_mcp_port: int = 8765
    kb_mcp_token: str = ""
    poc_proxy_enabled: bool = False
    log_retention_days: int = 0
    docker_image_prune_mode: str = "unused"
    docker_image_prune_build_cache: bool = True
    docker_image_prune_interval_hours: int = 24
    docker_image_prune_remove_stopped: bool = False
    docker_image_prune_max_gb: float = 0.0
    docker_image_prune_volumes: bool = False
    backup_enabled: bool = False
    backup_interval_hours: int = 24
    backup_keep: int = 7
    backup_dir: str = ""
    poc_observer_enabled: bool = True
    poc_observer_window_turns: int = 6
    poc_observer_max_interrupts: int = 2
    poc_observer_cooldown_turns: int = 2
    reviewer_enabled: bool = True
    review_max_rejects: int = 2
    docker_memory_enabled: bool = True
    docker_memory_top_k: int = 3
    poc_memory_enabled: bool = True
    metrics_cohort: str = "baseline"
    tools_builder_enabled: bool = False
    llm_providers: list[LlmProviderOut] = []
    llm_roles: dict[str, LlmRoleAssignment] = {}

    model_config = {"from_attributes": True}


class ModelPriceIn(BaseModel):
    model: str = ""
    input: float = 0
    output: float = 0
    cached: float = 0


class ModelPricesOut(BaseModel):
    currency: str = "USD"
    unit: str = "per_million"
    path: str = "config/model_prices.json"
    models: list[ModelPriceIn] = []
    role_models: dict[str, str] = {}
    error: str | None = None


class ModelPricesUpdate(BaseModel):
    models: list[ModelPriceIn] = []


class SettingsUpdate(BaseModel):
    max_concurrent_vuln_phases: int | None = None
    default_container_memory: str | None = None
    default_container_cpus: float | None = None
    max_containers: int | None = None
    kb_mcp_host: str | None = None
    kb_mcp_port: int | None = None
    kb_mcp_token: str | None = None
    poc_proxy_enabled: bool | None = None
    log_retention_days: int | None = None
    docker_image_prune_mode: str | None = None
    docker_image_prune_build_cache: bool | None = None
    docker_image_prune_interval_hours: int | None = None
    docker_image_prune_remove_stopped: bool | None = None
    docker_image_prune_max_gb: float | None = None
    docker_image_prune_volumes: bool | None = None
    backup_enabled: bool | None = None
    backup_interval_hours: int | None = None
    backup_keep: int | None = None
    backup_dir: str | None = None
    poc_observer_enabled: bool | None = None
    poc_observer_window_turns: int | None = None
    poc_observer_max_interrupts: int | None = None
    poc_observer_cooldown_turns: int | None = None
    reviewer_enabled: bool | None = None
    review_max_rejects: int | None = None
    docker_memory_enabled: bool | None = None
    docker_memory_top_k: int | None = None
    poc_memory_enabled: bool | None = None
    metrics_cohort: str | None = None
    tools_builder_enabled: bool | None = None
    llm_providers: list[LlmProviderIn] | None = None
    llm_roles: dict[str, LlmRoleAssignment] | None = None


class ToolCatalogItem(BaseModel):
    name: str
    provenance: str
    summary: str = ""
    path: str = ""
    entry: str = ""
    tags: list[str] = []
    version: int | None = None
    invoke_count: int | None = None
    last_invoked_at: str | None = None
    updated_at: str | None = None


class ToolsCatalogOut(BaseModel):
    tools: list[ToolCatalogItem]
    ai_tools_root: str
    manual_tools_root: str


class PocProxyOut(BaseModel):
    id: int
    name: str
    url: str
    enabled: bool
    created_at: datetime | None = None

    model_config = {"from_attributes": True}


class PocProxyCreate(BaseModel):
    name: str
    url: str
    enabled: bool = True


class PocProxyUpdate(BaseModel):
    name: str | None = None
    url: str | None = None
    enabled: bool | None = None


class PocProxyBatchCreate(BaseModel):
    """批量添加：text 每行一条代理 URL，可选 `名称|url`。"""

    text: str = Field(min_length=1, max_length=200_000)
    enabled: bool = True


class PocProxyBatchError(BaseModel):
    line: int
    message: str


class PocProxyBatchOut(BaseModel):
    created: list[PocProxyOut]
    errors: list[PocProxyBatchError] = []


class KbMcpStatusOut(BaseModel):
    running: bool
    host: str
    port: int
    url: str
    auth_enabled: bool
    pid: int | None = None
    error: str | None = None
    started_at: float | None = None


class KbMcpStartRequest(BaseModel):
    host: str | None = None
    port: int | None = None
    token: str | None = None


class LogCleanResult(BaseModel):
    deleted_count: int = 0
    freed_bytes: int = 0
    freed_mb: float = 0.0
    retention_days: int = 0
    cutoff: str | None = None
    skipped: bool = False
    reason: str | None = None


class DockerImageUsageOut(BaseModel):
    image_count: int = 0
    dangling_count: int = 0
    total_bytes: int = 0
    total_mb: float = 0.0
    total_gb: float = 0.0


class DockerImagePruneRequest(BaseModel):
    """手动清理镜像。

    mode：
      - dangling：仅悬空镜像
      - unused：所有未被容器引用的镜像
    remove_stopped：先删除已停止的 autopoc 容器，便于 unused 回收其镜像
    max_gb：仅删除小于该体积（GB）的镜像；0 / 省略 = 不限制
    prune_volumes：清理未被任何容器引用的本地 Volume
    """

    mode: str = "unused"
    prune_build_cache: bool = True
    remove_stopped: bool = False
    max_gb: float = 0.0
    prune_volumes: bool = False


class DockerImagePruneResult(BaseModel):
    mode: str = "dangling"
    skipped: bool = False
    reason: str | None = None
    images_deleted: int = 0
    containers_removed: int = 0
    build_cache_deleted: int = 0
    volumes_deleted: int = 0
    freed_bytes: int = 0
    freed_mb: float = 0.0
    max_gb: float = 0.0
    before: DockerImageUsageOut | None = None
    after: DockerImageUsageOut | None = None
    errors: list[str] = []


class HostStatsOut(BaseModel):
    cpu_percent: float
    memory_percent: float
    memory_used_gb: float
    memory_total_gb: float
    docker_containers_running: int
    docker_containers_total: int
    disk_percent: float


class TokenDailyPointOut(BaseModel):
    date: str
    avg_docker: float | None = None
    avg_poc: float | None = None
    avg_review: float | None = None
    avg_tools_builder: float | None = None
    avg_observer: float | None = None
    avg_total: float | None = None
    avg_input: float | None = None
    avg_output: float | None = None
    avg_cached: float | None = None
    avg_docker_input: float | None = None
    avg_docker_output: float | None = None
    avg_docker_cached: float | None = None
    avg_poc_input: float | None = None
    avg_poc_output: float | None = None
    avg_poc_cached: float | None = None
    avg_review_input: float | None = None
    avg_review_output: float | None = None
    avg_review_cached: float | None = None
    avg_tools_builder_input: float | None = None
    avg_tools_builder_output: float | None = None
    avg_tools_builder_cached: float | None = None
    avg_observer_input: float | None = None
    avg_observer_output: float | None = None
    avg_observer_cached: float | None = None
    cache_hit_rate: float | None = None  # 0–100；无 cached 落库时为 null
    n_docker: int = 0
    n_poc: int = 0
    n_review: int = 0
    n_tools_builder: int = 0
    n_observer: int = 0
    n_total: int = 0


class TokenDailyOut(BaseModel):
    days: int
    series: list[TokenDailyPointOut]


class DockerContainerOut(BaseModel):
    id: str
    short_id: str
    name: str
    status: str
    image: str
    ports: list[str] = []
    labels: dict[str, str] = {}
    vuln_identifier: str | None = None
    vulnerability_id: int | None = None
    created: str | None = None


class DockerStopRequest(BaseModel):
    ids: list[str] = Field(min_length=1, max_length=200)


class DockerStopItemOut(BaseModel):
    id: str
    status: str
    error: str | None = None


class DockerStopBatchOut(BaseModel):
    results: list[DockerStopItemOut]


class ArtifactContentOut(BaseModel):
    kind: str
    path: str
    content: str | None = None
    files: list[dict[str, Any]] = []


class FailureReasonItemOut(BaseModel):
    """docker/ 或 poc/ 下的 failure_reason.md。"""

    phase: str
    path: str
    content: str


class FailureReasonsOut(BaseModel):
    items: list[FailureReasonItemOut] = []


class RerunRequest(BaseModel):
    phase: str = Field(pattern="^(discover|docker|poc)$")
    # None=自动（有 session 则接续）；True=强制接续；False=全新 session
    resume: bool | None = None
    # 接续时的自然语言方向；留空则按原路径直接接续
    instruction: str | None = None


class VulnLogAppendRequest(BaseModel):
    """人工向 Codex 注入消息（仅用户原文；运行中打断 resume，或结束后轻量接续）。"""

    text: str = Field(min_length=1, max_length=8000)


class VulnInjectOut(BaseModel):
    ok: bool = True
    mode: Literal["inject", "resume"]
    phase: str | None = None
    message: str | None = None


class KbExportParts(BaseModel):
    """知识库导出可选部分。core（report / poc / nuclei）始终包含。"""

    docker: bool = True
    exp: bool = True
    docs: bool = True


class VulnDownloadRequest(KbExportParts):
    """批量打包下载指定漏洞的产物。"""

    ids: list[int] = Field(min_length=1, max_length=500)


class PocArgMeta(BaseModel):
    """从 argparse.add_argument 解析出的单个参数元数据。"""

    name: str
    flags: list[str] = []
    positional: bool = False
    required: bool = False
    arg_type: Literal["str", "int", "float", "bool"] = "str"
    default: Any = None
    help: str | None = None
    choices: list[str] | None = None


class PocScriptMeta(BaseModel):
    path: str
    description: str | None = None
    args: list[PocArgMeta] = []
    parse_ok: bool = True


class PocRunMetaOut(BaseModel):
    scripts: list[PocScriptMeta] = []
    target_url: str | None = None
    docker_status: str | None = None
    suggested: dict[str, str] = {}


class PocRunRequest(BaseModel):
    script: str = Field(min_length=1, max_length=512)
    args: dict[str, Any] = {}
    extra_args: list[str] = Field(default_factory=list, max_length=64)


class PocRunResultOut(BaseModel):
    script: str
    command: list[str]
    stdout: str
    stderr: str
    exit_code: int | None
    duration_ms: int
    timed_out: bool


class BackupFileOut(BaseModel):
    filename: str
    size_mb: float
    created_at: str  # ISO 格式


class BackupStatusOut(BaseModel):
    enabled: bool
    interval_hours: int
    keep: int
    backup_dir: str
    next_run_at: str | None = None   # ISO，调度器下次执行时间
    last_backup_at: str | None = None
    last_backup_file: str | None = None
    last_error: str | None = None
    files: list[BackupFileOut] = []


class KbImportResultOut(BaseModel):
    ok: bool
    replace: bool = False
    imported: int = 0
    skipped: int = 0
    failed: int = 0
    warnings: list[str] = []
    errors: list[str] = []
    message: str = ""


# --- Benchmark ---

class BenchmarkSwitches(BaseModel):
    docker_memory: bool = True
    poc_memory: bool = True
    reviewer: bool = True
    observer: bool = True


class BenchmarkSuiteIn(BaseModel):
    name: str
    type: str | None = "custom"
    vuln_ids: list[int]
    notes: str | None = None


class BenchmarkSuiteUpdate(BaseModel):
    name: str | None = None
    type: str | None = None
    vuln_ids: list[int] | None = None
    notes: str | None = None


class BenchmarkSuiteOut(BaseModel):
    id: str
    name: str
    type: str = "custom"
    vuln_ids: list[int]
    notes: str | None = None
    created_at: str | None = None
    updated_at: str | None = None
    messages: list[str] = []


class BenchmarkQueueItemIn(BaseModel):
    id: str | None = None
    suite_id: str
    label: str | None = None
    switches: BenchmarkSwitches = BenchmarkSwitches()


class BenchmarkQueueOut(BaseModel):
    items: list[BenchmarkQueueItemIn]


class BenchmarkStartIn(BaseModel):
    suite_id: str
    switches: BenchmarkSwitches = BenchmarkSwitches()
    label: str | None = None
    start_auto_after: bool = False


class BenchmarkQueueRunIn(BaseModel):
    from_index: int = 0
    start_auto_after: bool = False


class BenchmarkStatusOut(BaseModel):
    running: bool
    stopping: bool = False
    paused: bool = False
    active: dict | None = None


class BenchmarkValidateOut(BaseModel):
    ok: bool
    messages: list[str] = []
    groups: dict[str, list[int]] = {}
