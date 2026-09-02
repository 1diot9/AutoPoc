from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    create_engine,
    text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship, sessionmaker

from .config import DB_PATH


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class ComponentJob(Base):
    __tablename__ = "component_jobs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    component: Mapped[str] = mapped_column(String(256), nullable=False)
    mode: Mapped[str] = mapped_column(String(32), default="natural_language")
    input_text: Mapped[str | None] = mapped_column(Text, nullable=True)
    # 闭源任务用户提供的靶场地址（开源任务为空）
    target_url: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    # discover 完成后是否自动按优先级跑 docker + poc
    auto_mode: Mapped[bool] = mapped_column(Boolean, default=False)
    # 自动模式工作记录（JSON）：靶场 / PoC / 跳过项 / 停容器
    auto_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String(64), default="pending")
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )

    vulnerabilities: Mapped[list["Vulnerability"]] = relationship(
        back_populates="job", cascade="all, delete-orphan"
    )
    phase_runs: Mapped[list["PhaseRun"]] = relationship(
        back_populates="job", cascade="all, delete-orphan"
    )


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    job_id: Mapped[int] = mapped_column(ForeignKey("component_jobs.id"), nullable=False)
    identifier: Mapped[str] = mapped_column(String(128), nullable=False)
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    # 受影响组件标签（如 activemq / lodash）；discover 时由 Codex/爬虫填写
    component: Mapped[str | None] = mapped_column(String(256), nullable=True)
    vuln_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    severity: Mapped[str | None] = mapped_column(String(32), nullable=True)
    source_url: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    affected_versions: Mapped[str | None] = mapped_column(Text, nullable=True)
    # 用户/Codex 别名（JSON 字符串数组），正式 identifier 仍由系统生成
    aliases: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String(64), default="discovered")
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Reviewer：已打回次数；满 review_max_rejects 后标记 failed
    review_rounds: Mapped[int] = mapped_column(Integer, default=0)
    review_forced_pass: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )

    job: Mapped["ComponentJob"] = relationship(back_populates="vulnerabilities")
    docker_env: Mapped["DockerEnv | None"] = relationship(
        back_populates="vulnerability", uselist=False, cascade="all, delete-orphan"
    )
    artifact: Mapped["Artifact | None"] = relationship(
        back_populates="vulnerability", uselist=False, cascade="all, delete-orphan"
    )
    phase_runs: Mapped[list["PhaseRun"]] = relationship(
        back_populates="vulnerability", cascade="all, delete-orphan"
    )


class DockerEnv(Base):
    __tablename__ = "docker_envs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    vulnerability_id: Mapped[int] = mapped_column(
        ForeignKey("vulnerabilities.id"), unique=True, nullable=False
    )
    image: Mapped[str | None] = mapped_column(String(512), nullable=True)
    container_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    container_name: Mapped[str | None] = mapped_column(String(256), nullable=True)
    status: Mapped[str] = mapped_column(String(64), default="absent")
    host_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    container_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    jdwp_host_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    jdwp_container_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    inspect_host_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    inspect_container_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    debugpy_host_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    debugpy_container_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    xdebug_client_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    runtime: Mapped[str | None] = mapped_column(String(32), nullable=True)
    target_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    memory_limit: Mapped[str | None] = mapped_column(String(32), nullable=True)
    cpu_limit: Mapped[float | None] = mapped_column(Float, nullable=True)
    compose_or_run_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )

    vulnerability: Mapped["Vulnerability"] = relationship(back_populates="docker_env")


class Artifact(Base):
    __tablename__ = "artifacts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    vulnerability_id: Mapped[int] = mapped_column(
        ForeignKey("vulnerabilities.id"), unique=True, nullable=False
    )
    report_path: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    poc_path: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    nuclei_path: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    exp_path: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    reproduction_result: Mapped[str] = mapped_column(String(32), default="unknown")
    nuclei_result: Mapped[str | None] = mapped_column(String(32), nullable=True)
    nuclei_output: Mapped[str | None] = mapped_column(Text, nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )

    vulnerability: Mapped["Vulnerability"] = relationship(back_populates="artifact")


class PhaseRun(Base):
    __tablename__ = "phase_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    job_id: Mapped[int | None] = mapped_column(ForeignKey("component_jobs.id"), nullable=True)
    vulnerability_id: Mapped[int | None] = mapped_column(
        ForeignKey("vulnerabilities.id"), nullable=True
    )
    phase: Mapped[str] = mapped_column(String(96), nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="pending")
    codex_session: Mapped[str | None] = mapped_column(String(128), nullable=True)
    log_path: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    exit_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    tokens_input: Mapped[int | None] = mapped_column(Integer, nullable=True)
    tokens_output: Mapped[int | None] = mapped_column(Integer, nullable=True)
    tokens_cached: Mapped[int | None] = mapped_column(Integer, nullable=True)
    tokens_total: Mapped[int | None] = mapped_column(Integer, nullable=True)
    tokens_observer_input: Mapped[int | None] = mapped_column(Integer, nullable=True)
    tokens_observer_output: Mapped[int | None] = mapped_column(Integer, nullable=True)
    tokens_observer_cached: Mapped[int | None] = mapped_column(Integer, nullable=True)
    tokens_observer_total: Mapped[int | None] = mapped_column(Integer, nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    job: Mapped["ComponentJob | None"] = relationship(back_populates="phase_runs")
    vulnerability: Mapped["Vulnerability | None"] = relationship(back_populates="phase_runs")


class AppSettings(Base):
    __tablename__ = "app_settings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    max_concurrent_vuln_phases: Mapped[int] = mapped_column(Integer, default=1)
    default_container_memory: Mapped[str] = mapped_column(String(32), default="1g")
    default_container_cpus: Mapped[float] = mapped_column(Float, default=1.0)
    max_containers: Mapped[int] = mapped_column(Integer, default=8)
    # 漏洞库 MCP HTTP
    kb_mcp_host: Mapped[str] = mapped_column(String(128), default="127.0.0.1")
    kb_mcp_port: Mapped[int] = mapped_column(Integer, default=8765)
    kb_mcp_token: Mapped[str] = mapped_column(String(256), default="")
    # PoC 代理池总开关
    poc_proxy_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    # 日志保留天数（0 = 不自动清理）
    log_retention_days: Mapped[int] = mapped_column(Integer, default=0)
    # Docker 镜像自动清理：off | dangling | unused
    docker_image_prune_mode: Mapped[str] = mapped_column(String(32), default="unused")
    docker_image_prune_build_cache: Mapped[bool] = mapped_column(Boolean, default=True)
    docker_image_prune_interval_hours: Mapped[int] = mapped_column(Integer, default=24)
    docker_image_prune_remove_stopped: Mapped[bool] = mapped_column(Boolean, default=False)
    # 仅清理小于该体积（GB）的镜像；0 = 不限制
    docker_image_prune_max_gb: Mapped[float] = mapped_column(Float, default=0.0)
    # 是否清理未被容器引用的本地 Volume
    docker_image_prune_volumes: Mapped[bool] = mapped_column(Boolean, default=False)
    # 定时备份
    backup_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    backup_interval_hours: Mapped[int] = mapped_column(Integer, default=24)
    backup_keep: Mapped[int] = mapped_column(Integer, default=7)
    backup_dir: Mapped[str] = mapped_column(String(1024), default="")
    # PoC Observer（目标漂移审查）
    poc_observer_enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    poc_observer_window_turns: Mapped[int] = mapped_column(Integer, default=6)
    poc_observer_max_interrupts: Mapped[int] = mapped_column(Integer, default=2)
    poc_observer_cooldown_turns: Mapped[int] = mapped_column(Integer, default=2)
    # PoC/nuclei Reviewer（产物门禁）
    reviewer_enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    review_max_rejects: Mapped[int] = mapped_column(Integer, default=2)
    # Docker 跨漏洞 Memory
    docker_memory_enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    docker_memory_top_k: Mapped[int] = mapped_column(Integer, default=3)
    # PoC 跨漏洞 Memory（复现要点）
    poc_memory_enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    # 实验 cohort 标签（写入 auto summary / metrics）
    metrics_cohort: Mapped[str] = mapped_column(String(64), default="baseline")
    # LLM Provider 列表 + Worker/Reviewer/Observer/Tools Builder 角色分配（JSON）
    llm_providers: Mapped[str] = mapped_column(Text, default="[]")
    llm_roles: Mapped[str] = mapped_column(Text, default="{}")
    # Tools Builder（completed 后从 tmp/ 演进 data/tools）
    tools_builder_enabled: Mapped[bool] = mapped_column(Boolean, default=False)


class PocProxy(Base):
    __tablename__ = "poc_proxies"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    url: Mapped[str] = mapped_column(String(1024), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


engine = create_engine(f"sqlite:///{DB_PATH}", connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)


def init_db() -> None:
    Base.metadata.create_all(bind=engine)
    _migrate_component_jobs()
    _migrate_vulnerabilities()
    _migrate_artifacts()
    _migrate_docker_envs()
    _migrate_phase_runs()
    _migrate_app_settings()
    _normalize_vulnerability_components()
    with SessionLocal() as db:
        if db.query(AppSettings).first() is None:
            from .config import settings

            db.add(
                AppSettings(
                    max_concurrent_vuln_phases=settings.max_concurrent_vuln_phases,
                    default_container_memory=settings.default_container_memory,
                    default_container_cpus=settings.default_container_cpus,
                    max_containers=settings.max_containers,
                    kb_mcp_host=settings.kb_mcp_host,
                    kb_mcp_port=settings.kb_mcp_port,
                    kb_mcp_token=settings.kb_token or "",
                )
            )
            db.commit()


def _migrate_component_jobs() -> None:
    with engine.connect() as conn:
        rows = conn.execute(text("PRAGMA table_info(component_jobs)")).fetchall()
        names = {row[1] for row in rows}
        if "mode" not in names:
            conn.execute(
                text("ALTER TABLE component_jobs ADD COLUMN mode VARCHAR(32) DEFAULT 'natural_language'")
            )
        if "input_text" not in names:
            conn.execute(text("ALTER TABLE component_jobs ADD COLUMN input_text TEXT"))
        if "auto_mode" not in names:
            conn.execute(
                text("ALTER TABLE component_jobs ADD COLUMN auto_mode BOOLEAN DEFAULT 0")
            )
        if "auto_summary" not in names:
            conn.execute(text("ALTER TABLE component_jobs ADD COLUMN auto_summary TEXT"))
        if "target_url" not in names:
            conn.execute(
                text("ALTER TABLE component_jobs ADD COLUMN target_url VARCHAR(1024)")
            )
        conn.commit()


def _migrate_vulnerabilities() -> None:
    with engine.connect() as conn:
        rows = conn.execute(text("PRAGMA table_info(vulnerabilities)")).fetchall()
        names = {row[1] for row in rows}
        if "vuln_type" not in names:
            conn.execute(text("ALTER TABLE vulnerabilities ADD COLUMN vuln_type VARCHAR(64)"))
        if "component" not in names:
            conn.execute(text("ALTER TABLE vulnerabilities ADD COLUMN component VARCHAR(256)"))
            # 旧数据用所属任务的 component 回填
            conn.execute(
                text(
                    "UPDATE vulnerabilities SET component = ("
                    "SELECT component FROM component_jobs "
                    "WHERE component_jobs.id = vulnerabilities.job_id"
                    ") WHERE component IS NULL"
                )
            )
        if "aliases" not in names:
            conn.execute(text("ALTER TABLE vulnerabilities ADD COLUMN aliases TEXT"))
        if "review_rounds" not in names:
            conn.execute(
                text("ALTER TABLE vulnerabilities ADD COLUMN review_rounds INTEGER DEFAULT 0")
            )
        if "review_forced_pass" not in names:
            conn.execute(
                text(
                    "ALTER TABLE vulnerabilities ADD COLUMN review_forced_pass "
                    "BOOLEAN DEFAULT 0"
                )
            )
        conn.commit()


def _normalize_vulnerability_components() -> None:
    from .component_label import normalize_component_label

    with SessionLocal() as db:
        rows = db.query(Vulnerability).all()
        changed = False
        for v in rows:
            norm = normalize_component_label(v.component)
            if norm and norm != (v.component or ""):
                v.component = norm
                changed = True
        if changed:
            db.commit()


def _migrate_artifacts() -> None:
    with engine.connect() as conn:
        rows = conn.execute(text("PRAGMA table_info(artifacts)")).fetchall()
        names = {row[1] for row in rows}
        if "exp_path" not in names:
            conn.execute(text("ALTER TABLE artifacts ADD COLUMN exp_path VARCHAR(1024)"))
        conn.commit()


def _migrate_docker_envs() -> None:
    with engine.connect() as conn:
        rows = conn.execute(text("PRAGMA table_info(docker_envs)")).fetchall()
        names = {row[1] for row in rows}
        if "inspect_host_port" not in names:
            conn.execute(text("ALTER TABLE docker_envs ADD COLUMN inspect_host_port INTEGER"))
        if "inspect_container_port" not in names:
            conn.execute(text("ALTER TABLE docker_envs ADD COLUMN inspect_container_port INTEGER"))
        if "debugpy_host_port" not in names:
            conn.execute(text("ALTER TABLE docker_envs ADD COLUMN debugpy_host_port INTEGER"))
        if "debugpy_container_port" not in names:
            conn.execute(text("ALTER TABLE docker_envs ADD COLUMN debugpy_container_port INTEGER"))
        if "xdebug_client_port" not in names:
            conn.execute(text("ALTER TABLE docker_envs ADD COLUMN xdebug_client_port INTEGER"))
        if "runtime" not in names:
            conn.execute(text("ALTER TABLE docker_envs ADD COLUMN runtime VARCHAR(32)"))
        conn.commit()


def _migrate_phase_runs() -> None:
    with engine.connect() as conn:
        rows = conn.execute(text("PRAGMA table_info(phase_runs)")).fetchall()
        names = {row[1] for row in rows}
        if "tokens_input" not in names:
            conn.execute(text("ALTER TABLE phase_runs ADD COLUMN tokens_input INTEGER"))
        if "tokens_output" not in names:
            conn.execute(text("ALTER TABLE phase_runs ADD COLUMN tokens_output INTEGER"))
        if "tokens_cached" not in names:
            conn.execute(text("ALTER TABLE phase_runs ADD COLUMN tokens_cached INTEGER"))
        if "tokens_total" not in names:
            conn.execute(text("ALTER TABLE phase_runs ADD COLUMN tokens_total INTEGER"))
        if "tokens_observer_input" not in names:
            conn.execute(
                text("ALTER TABLE phase_runs ADD COLUMN tokens_observer_input INTEGER")
            )
        if "tokens_observer_output" not in names:
            conn.execute(
                text("ALTER TABLE phase_runs ADD COLUMN tokens_observer_output INTEGER")
            )
        if "tokens_observer_cached" not in names:
            conn.execute(
                text("ALTER TABLE phase_runs ADD COLUMN tokens_observer_cached INTEGER")
            )
        if "tokens_observer_total" not in names:
            conn.execute(
                text("ALTER TABLE phase_runs ADD COLUMN tokens_observer_total INTEGER")
            )
        conn.commit()


def _migrate_app_settings() -> None:
    with engine.connect() as conn:
        rows = conn.execute(text("PRAGMA table_info(app_settings)")).fetchall()
        names = {row[1] for row in rows}
        if "kb_mcp_host" not in names:
            conn.execute(
                text("ALTER TABLE app_settings ADD COLUMN kb_mcp_host VARCHAR(128) DEFAULT '127.0.0.1'")
            )
        if "kb_mcp_port" not in names:
            conn.execute(text("ALTER TABLE app_settings ADD COLUMN kb_mcp_port INTEGER DEFAULT 8765"))
        if "kb_mcp_token" not in names:
            conn.execute(text("ALTER TABLE app_settings ADD COLUMN kb_mcp_token VARCHAR(256) DEFAULT ''"))
        if "poc_proxy_enabled" not in names:
            conn.execute(
                text("ALTER TABLE app_settings ADD COLUMN poc_proxy_enabled BOOLEAN DEFAULT 0")
            )
        if "log_retention_days" not in names:
            conn.execute(
                text("ALTER TABLE app_settings ADD COLUMN log_retention_days INTEGER DEFAULT 0")
            )
        if "docker_image_prune_mode" not in names:
            conn.execute(
                text(
                    "ALTER TABLE app_settings ADD COLUMN docker_image_prune_mode "
                    "VARCHAR(32) DEFAULT 'unused'"
                )
            )
        if "docker_image_prune_build_cache" not in names:
            conn.execute(
                text(
                    "ALTER TABLE app_settings ADD COLUMN docker_image_prune_build_cache "
                    "BOOLEAN DEFAULT 1"
                )
            )
        if "docker_image_prune_interval_hours" not in names:
            conn.execute(
                text(
                    "ALTER TABLE app_settings ADD COLUMN docker_image_prune_interval_hours "
                    "INTEGER DEFAULT 24"
                )
            )
        if "docker_image_prune_remove_stopped" not in names:
            conn.execute(
                text(
                    "ALTER TABLE app_settings ADD COLUMN docker_image_prune_remove_stopped "
                    "BOOLEAN DEFAULT 0"
                )
            )
        if "docker_image_prune_max_gb" not in names:
            conn.execute(
                text(
                    "ALTER TABLE app_settings ADD COLUMN docker_image_prune_max_gb "
                    "FLOAT DEFAULT 0"
                )
            )
        if "docker_image_prune_volumes" not in names:
            conn.execute(
                text(
                    "ALTER TABLE app_settings ADD COLUMN docker_image_prune_volumes "
                    "BOOLEAN DEFAULT 0"
                )
            )
        if "backup_enabled" not in names:
            conn.execute(
                text("ALTER TABLE app_settings ADD COLUMN backup_enabled BOOLEAN DEFAULT 0")
            )
        if "backup_interval_hours" not in names:
            conn.execute(
                text("ALTER TABLE app_settings ADD COLUMN backup_interval_hours INTEGER DEFAULT 24")
            )
        if "backup_keep" not in names:
            conn.execute(
                text("ALTER TABLE app_settings ADD COLUMN backup_keep INTEGER DEFAULT 7")
            )
        if "backup_dir" not in names:
            conn.execute(
                text("ALTER TABLE app_settings ADD COLUMN backup_dir VARCHAR(1024) DEFAULT ''")
            )
        if "poc_observer_enabled" not in names:
            conn.execute(
                text(
                    "ALTER TABLE app_settings ADD COLUMN poc_observer_enabled "
                    "BOOLEAN DEFAULT 1"
                )
            )
        if "poc_observer_window_turns" not in names:
            conn.execute(
                text(
                    "ALTER TABLE app_settings ADD COLUMN poc_observer_window_turns "
                    "INTEGER DEFAULT 6"
                )
            )
        if "poc_observer_max_interrupts" not in names:
            conn.execute(
                text(
                    "ALTER TABLE app_settings ADD COLUMN poc_observer_max_interrupts "
                    "INTEGER DEFAULT 2"
                )
            )
        if "poc_observer_cooldown_turns" not in names:
            conn.execute(
                text(
                    "ALTER TABLE app_settings ADD COLUMN poc_observer_cooldown_turns "
                    "INTEGER DEFAULT 2"
                )
            )
        if "reviewer_enabled" not in names:
            conn.execute(
                text(
                    "ALTER TABLE app_settings ADD COLUMN reviewer_enabled BOOLEAN DEFAULT 1"
                )
            )
        if "review_max_rejects" not in names:
            conn.execute(
                text(
                    "ALTER TABLE app_settings ADD COLUMN review_max_rejects INTEGER DEFAULT 2"
                )
            )
        if "docker_memory_enabled" not in names:
            conn.execute(
                text(
                    "ALTER TABLE app_settings ADD COLUMN docker_memory_enabled "
                    "BOOLEAN DEFAULT 1"
                )
            )
        if "docker_memory_top_k" not in names:
            conn.execute(
                text(
                    "ALTER TABLE app_settings ADD COLUMN docker_memory_top_k INTEGER DEFAULT 3"
                )
            )
        if "poc_memory_enabled" not in names:
            conn.execute(
                text(
                    "ALTER TABLE app_settings ADD COLUMN poc_memory_enabled "
                    "BOOLEAN DEFAULT 1"
                )
            )
        if "metrics_cohort" not in names:
            conn.execute(
                text(
                    "ALTER TABLE app_settings ADD COLUMN metrics_cohort "
                    "VARCHAR(64) DEFAULT 'baseline'"
                )
            )
        if "llm_providers" not in names:
            conn.execute(
                text("ALTER TABLE app_settings ADD COLUMN llm_providers TEXT DEFAULT '[]'")
            )
        if "llm_roles" not in names:
            conn.execute(
                text("ALTER TABLE app_settings ADD COLUMN llm_roles TEXT DEFAULT '{}'")
            )
        if "tools_builder_enabled" not in names:
            conn.execute(
                text(
                    "ALTER TABLE app_settings ADD COLUMN tools_builder_enabled "
                    "BOOLEAN DEFAULT 0"
                )
            )
        conn.commit()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
