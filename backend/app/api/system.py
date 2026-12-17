import psutil
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ..models import AppSettings, PocProxy, get_db
from ..schemas import (
    HostStatsOut,
    KbMcpStartRequest,
    KbMcpStatusOut,
    LlmListModelsOut,
    LlmListModelsRequest,
    LlmTestOut,
    LlmTestRequest,
    LogCleanResult,
    PocProxyBatchCreate,
    PocProxyBatchError,
    PocProxyBatchOut,
    PocProxyCreate,
    PocProxyOut,
    PocProxyUpdate,
    ModelPricesOut,
    ModelPricesUpdate,
    SettingsOut,
    SettingsUpdate,
    TokenDailyOut,
)
from ..services.docker_service import docker_service
from ..services.kb_mcp_manager import kb_mcp_manager
from ..services.metrics import daily_token_averages
from ..services.pipeline import pipeline_manager
from .migration import backup_scheduler
from ..services.proxy_pool import parse_proxy_lines, validate_proxy_url

router = APIRouter(prefix="/api/system", tags=["system"])


@router.get("/stats", response_model=HostStatsOut)
def host_stats():
    mem = psutil.virtual_memory()
    disk = psutil.disk_usage("/")
    running, total = (0, 0)
    try:
        if docker_service.ping():
            running, total = docker_service.count_running()
    except Exception:  # noqa: BLE001
        pass
    return HostStatsOut(
        cpu_percent=psutil.cpu_percent(interval=0.1),
        memory_percent=mem.percent,
        memory_used_gb=round(mem.used / (1024**3), 2),
        memory_total_gb=round(mem.total / (1024**3), 2),
        docker_containers_running=running,
        docker_containers_total=total,
        disk_percent=disk.percent,
    )


@router.get("/metrics/tokens-daily", response_model=TokenDailyOut)
def tokens_daily(days: int = 30):
    """各阶段 + 总体日均 token（按 PhaseRun.finished_at，UTC 日）。"""
    if days < 1 or days > 365:
        raise HTTPException(400, "days 必须在 1–365")
    return TokenDailyOut.model_validate(daily_token_averages(days=days))


def _role_models(db: Session) -> dict[str, str]:
    from ..services.llm_settings import LLM_ROLES, resolve_role_llm

    row = db.query(AppSettings).first()
    out: dict[str, str] = {}
    for role in LLM_ROLES:
        try:
            resolved = resolve_role_llm(row, role)
        except Exception:  # noqa: BLE001
            resolved = None
        out[role] = (resolved.model if resolved else "").strip()
    return out


@router.get("/model-prices", response_model=ModelPricesOut)
def get_model_prices(db: Session = Depends(get_db)):
    """仓库内模型单价（config/model_prices.json）及当前各角色解析到的模型名。"""
    from ..services.model_prices import load_catalog

    catalog = load_catalog()
    return ModelPricesOut(
        currency=catalog["currency"],
        unit=catalog["unit"],
        models=catalog["models"],
        role_models=_role_models(db),
        error=catalog.get("error"),
    )


@router.put("/model-prices", response_model=ModelPricesOut)
def put_model_prices(body: ModelPricesUpdate, db: Session = Depends(get_db)):
    """整表写回 config/model_prices.json，供提交到 Git。"""
    from ..services.model_prices import save_catalog

    try:
        catalog = save_catalog([item.model_dump() for item in body.models])
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return ModelPricesOut(
        currency=catalog["currency"],
        unit=catalog["unit"],
        models=catalog["models"],
        role_models=_role_models(db),
        error=None,
    )


@router.get("/settings", response_model=SettingsOut)
def get_settings(db: Session = Depends(get_db)):
    from ..services.llm_settings import settings_out_from_row

    row = db.query(AppSettings).first()
    return settings_out_from_row(row)


@router.put("/settings", response_model=SettingsOut)
def update_settings(body: SettingsUpdate, db: Session = Depends(get_db)):
    from ..services.llm_settings import (
        dump_providers_json,
        dump_roles_json,
        load_providers_raw,
        merge_providers_update,
        settings_out_from_row,
        validate_and_dump_roles,
    )

    row = db.query(AppSettings).first()
    data = body.model_dump(exclude_unset=True)
    if "kb_mcp_port" in data and data["kb_mcp_port"] is not None:
        port = int(data["kb_mcp_port"])
        if port < 1 or port > 65535:
            raise HTTPException(400, "kb_mcp_port 必须在 1–65535")
        if kb_mcp_manager.status().running and port != row.kb_mcp_port:
            raise HTTPException(400, "MCP 运行中无法更改端口，请先停止")
    if "kb_mcp_host" in data and data["kb_mcp_host"] is not None:
        host = str(data["kb_mcp_host"]).strip() or "127.0.0.1"
        data["kb_mcp_host"] = host
        if kb_mcp_manager.status().running and host != (row.kb_mcp_host or ""):
            raise HTTPException(400, "MCP 运行中无法更改绑定地址，请先停止")
    if "poc_observer_window_turns" in data and data["poc_observer_window_turns"] is not None:
        n = int(data["poc_observer_window_turns"])
        if n < 1 or n > 30:
            raise HTTPException(400, "poc_observer_window_turns 必须在 1–30")
    if "poc_observer_max_interrupts" in data and data["poc_observer_max_interrupts"] is not None:
        n = int(data["poc_observer_max_interrupts"])
        if n < 0 or n > 10:
            raise HTTPException(400, "poc_observer_max_interrupts 必须在 0–10")
    if "poc_observer_cooldown_turns" in data and data["poc_observer_cooldown_turns"] is not None:
        n = int(data["poc_observer_cooldown_turns"])
        if n < 0 or n > 20:
            raise HTTPException(400, "poc_observer_cooldown_turns 必须在 0–20")
    if "review_max_rejects" in data and data["review_max_rejects"] is not None:
        n = int(data["review_max_rejects"])
        if n < 0 or n > 5:
            raise HTTPException(400, "review_max_rejects 必须在 0–5")
    if "metrics_cohort" in data and data["metrics_cohort"] is not None:
        cohort = str(data["metrics_cohort"]).strip() or "baseline"
        if len(cohort) > 64:
            raise HTTPException(400, "metrics_cohort 最长 64 字符")
        data["metrics_cohort"] = cohort
    if "docker_image_prune_mode" in data and data["docker_image_prune_mode"] is not None:
        from ..services.image_cleaner import normalize_mode

        raw = str(data["docker_image_prune_mode"]).strip().lower()
        if raw not in ("off", "dangling", "unused"):
            raise HTTPException(400, "docker_image_prune_mode 须为 off / dangling / unused")
        data["docker_image_prune_mode"] = normalize_mode(raw)
    if "docker_image_prune_interval_hours" in data and data["docker_image_prune_interval_hours"] is not None:
        from ..services.image_cleaner import clamp_interval_hours

        hours = int(data["docker_image_prune_interval_hours"])
        if hours < 1 or hours > 720:
            raise HTTPException(400, "docker_image_prune_interval_hours 必须在 1–720")
        data["docker_image_prune_interval_hours"] = clamp_interval_hours(hours)
    if "docker_image_prune_max_gb" in data and data["docker_image_prune_max_gb"] is not None:
        from ..services.image_cleaner import clamp_max_gb

        try:
            max_gb = float(data["docker_image_prune_max_gb"])
        except (TypeError, ValueError) as exc:
            raise HTTPException(400, "docker_image_prune_max_gb 须为数字") from exc
        if max_gb < 0 or max_gb > 500:
            raise HTTPException(400, "docker_image_prune_max_gb 必须在 0–500（0 = 不限制）")
        data["docker_image_prune_max_gb"] = clamp_max_gb(max_gb)

    # LLM：先合并 providers，再校验 roles 引用
    providers_payload = data.pop("llm_providers", None)
    roles_payload = data.pop("llm_roles", None)
    final_providers = load_providers_raw(row)
    if providers_payload is not None:
        try:
            final_providers = merge_providers_update(
                load_providers_raw(row),
                body.llm_providers or [],
            )
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        data["llm_providers"] = dump_providers_json(final_providers)
    if roles_payload is not None:
        provider_ids = {
            str(p.get("id") or "").strip()
            for p in final_providers
            if str(p.get("id") or "").strip()
        }
        try:
            roles_dump = validate_and_dump_roles(body.llm_roles or {}, provider_ids)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        data["llm_roles"] = dump_roles_json(roles_dump)

    for k, v in data.items():
        setattr(row, k, v)
    db.commit()
    db.refresh(row)
    if "max_concurrent_vuln_phases" in data:
        pipeline_manager.refresh_semaphore(row.max_concurrent_vuln_phases)
    # 同步到管理器（未运行时也更新期望配置）
    try:
        kb_mcp_manager.configure(
            host=row.kb_mcp_host,
            port=row.kb_mcp_port,
            token=row.kb_mcp_token or "",
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    # 同步定时备份调度器
    _backup_keys = {"backup_enabled", "backup_interval_hours", "backup_keep", "backup_dir"}
    if data.keys() & _backup_keys:
        backup_scheduler.configure(
            enabled=bool(row.backup_enabled),
            interval_hours=int(row.backup_interval_hours),
            keep=int(row.backup_keep),
            backup_dir=str(row.backup_dir or ""),
        )
    return settings_out_from_row(row)


@router.post("/llm/models", response_model=LlmListModelsOut)
def list_llm_models(body: LlmListModelsRequest, db: Session = Depends(get_db)):
    """拉取 OpenAI 兼容 Provider 的可用模型列表（GET …/models）。"""
    from ..services.llm_settings import list_provider_models

    row = db.query(AppSettings).first()
    try:
        models, source = list_provider_models(
            row,
            provider_id=body.provider_id or "",
            base_url=body.base_url,
            env_key=body.env_key,
            api_key=body.api_key,
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return LlmListModelsOut(models=models, source=source, count=len(models))


@router.post("/llm/test", response_model=LlmTestOut)
def test_llm_provider(body: LlmTestRequest, db: Session = Depends(get_db)):
    """测试 Provider 连通性（GET /models；可选再探测 chat/responses）。"""
    from ..services.llm_settings import test_provider_connection

    row = db.query(AppSettings).first()
    result = test_provider_connection(
        row,
        provider_id=body.provider_id or "",
        base_url=body.base_url,
        env_key=body.env_key,
        api_key=body.api_key,
        wire_api=body.wire_api,
        model=body.model,
        models=list(body.models or []),
    )
    return LlmTestOut.model_validate(result)


@router.get("/proxies", response_model=list[PocProxyOut])
def list_proxies(db: Session = Depends(get_db)):
    rows = db.query(PocProxy).order_by(PocProxy.id.asc()).all()
    return [PocProxyOut.model_validate(r) for r in rows]


@router.post("/proxies", response_model=PocProxyOut)
def create_proxy(body: PocProxyCreate, db: Session = Depends(get_db)):
    name = (body.name or "").strip()
    if not name:
        raise HTTPException(400, "名称不能为空")
    try:
        url = validate_proxy_url(body.url)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    row = PocProxy(name=name, url=url, enabled=bool(body.enabled))
    db.add(row)
    db.commit()
    db.refresh(row)
    return PocProxyOut.model_validate(row)


@router.post("/proxies/batch", response_model=PocProxyBatchOut)
def create_proxies_batch(body: PocProxyBatchCreate, db: Session = Depends(get_db)):
    parsed, parse_errors = parse_proxy_lines(body.text)
    if not parsed and not parse_errors:
        raise HTTPException(400, "没有可添加的代理（空行已忽略）")
    if not parsed and parse_errors:
        return PocProxyBatchOut(
            created=[],
            errors=[PocProxyBatchError(line=ln, message=msg) for ln, msg in parse_errors],
        )

    created_rows: list[PocProxy] = []
    for name, url in parsed:
        row = PocProxy(name=name, url=url, enabled=bool(body.enabled))
        db.add(row)
        created_rows.append(row)
    db.commit()
    for row in created_rows:
        db.refresh(row)
    return PocProxyBatchOut(
        created=[PocProxyOut.model_validate(r) for r in created_rows],
        errors=[PocProxyBatchError(line=ln, message=msg) for ln, msg in parse_errors],
    )


@router.put("/proxies/{proxy_id}", response_model=PocProxyOut)
def update_proxy(proxy_id: int, body: PocProxyUpdate, db: Session = Depends(get_db)):
    row = db.query(PocProxy).filter(PocProxy.id == proxy_id).first()
    if row is None:
        raise HTTPException(404, "代理不存在")
    data = body.model_dump(exclude_unset=True)
    if "name" in data:
        name = (data["name"] or "").strip()
        if not name:
            raise HTTPException(400, "名称不能为空")
        data["name"] = name
    if "url" in data:
        try:
            data["url"] = validate_proxy_url(data["url"])
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
    for k, v in data.items():
        setattr(row, k, v)
    db.commit()
    db.refresh(row)
    return PocProxyOut.model_validate(row)


@router.delete("/proxies/{proxy_id}")
def delete_proxy(proxy_id: int, db: Session = Depends(get_db)):
    row = db.query(PocProxy).filter(PocProxy.id == proxy_id).first()
    if row is None:
        raise HTTPException(404, "代理不存在")
    db.delete(row)
    db.commit()
    return {"ok": True}


@router.get("/kb-mcp", response_model=KbMcpStatusOut)
def kb_mcp_status():
    return KbMcpStatusOut.model_validate(kb_mcp_manager.status().as_dict())


@router.post("/kb-mcp/start", response_model=KbMcpStatusOut)
def kb_mcp_start(body: KbMcpStartRequest | None = None, db: Session = Depends(get_db)):
    row = db.query(AppSettings).first()
    body = body or KbMcpStartRequest()
    host = body.host if body.host is not None else (row.kb_mcp_host if row else None)
    port = body.port if body.port is not None else (row.kb_mcp_port if row else None)
    token = body.token if body.token is not None else (row.kb_mcp_token if row else None)

    # 启动前把最终参数写回设置
    if row is not None:
        if host is not None:
            row.kb_mcp_host = host.strip() or "127.0.0.1"
            host = row.kb_mcp_host
        if port is not None:
            row.kb_mcp_port = int(port)
            port = row.kb_mcp_port
        if token is not None:
            row.kb_mcp_token = token
        db.commit()
        db.refresh(row)

    try:
        st = kb_mcp_manager.start(host=host, port=port, token=token)
    except (RuntimeError, ValueError) as exc:
        raise HTTPException(400, str(exc)) from exc
    return KbMcpStatusOut.model_validate(st.as_dict())


@router.post("/kb-mcp/stop", response_model=KbMcpStatusOut)
def kb_mcp_stop():
    st = kb_mcp_manager.stop()
    return KbMcpStatusOut.model_validate(st.as_dict())


@router.post("/log/clean", response_model=LogCleanResult)
def clean_logs(retention_days: int | None = None, db: Session = Depends(get_db)):
    """手动触发日志清理。

    - retention_days：保留天数（Query 参数）；省略则读取系统设置中的值。
      设置值为 0 时跳过自动清理，但手动接口仍可通过显式传 retention_days 执行。
    """
    from ..services.log_cleaner import run_cleanup

    if retention_days is None:
        row = db.query(AppSettings).first()
        days = int(getattr(row, "log_retention_days", 0) or 0)
    else:
        days = retention_days

    result = run_cleanup(days)
    return LogCleanResult(**result)
