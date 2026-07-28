import psutil
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ..models import AppSettings, get_db
from ..schemas import (
    HostStatsOut,
    KbMcpStartRequest,
    KbMcpStatusOut,
    SettingsOut,
    SettingsUpdate,
)
from ..services.docker_service import docker_service
from ..services.kb_mcp_manager import kb_mcp_manager
from ..services.pipeline import pipeline_manager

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


@router.get("/settings", response_model=SettingsOut)
def get_settings(db: Session = Depends(get_db)):
    row = db.query(AppSettings).first()
    return SettingsOut.model_validate(row)


@router.put("/settings", response_model=SettingsOut)
def update_settings(body: SettingsUpdate, db: Session = Depends(get_db)):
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
    return SettingsOut.model_validate(row)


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
