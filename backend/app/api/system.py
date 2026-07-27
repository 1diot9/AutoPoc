import psutil
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from ..models import AppSettings, get_db
from ..schemas import HostStatsOut, SettingsOut, SettingsUpdate
from ..services.docker_service import docker_service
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
    for k, v in data.items():
        setattr(row, k, v)
    db.commit()
    db.refresh(row)
    if "max_concurrent_vuln_phases" in data:
        pipeline_manager.refresh_semaphore(row.max_concurrent_vuln_phases)
    return SettingsOut.model_validate(row)
