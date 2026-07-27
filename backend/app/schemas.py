from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class JobCreate(BaseModel):
    component: str = Field(min_length=1, max_length=256)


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
    started_at: datetime | None
    finished_at: datetime | None

    model_config = {"from_attributes": True}


class VulnerabilityOut(BaseModel):
    id: int
    job_id: int
    identifier: str
    title: str
    summary: str | None
    severity: str | None
    source_url: str | None
    affected_versions: str | None
    status: str
    error: str | None
    created_at: datetime
    updated_at: datetime
    docker_env: DockerEnvOut | None = None
    artifact: ArtifactOut | None = None
    phase_runs: list[PhaseRunOut] = []

    model_config = {"from_attributes": True}


class JobOut(BaseModel):
    id: int
    component: str
    status: str
    error: str | None
    created_at: datetime
    updated_at: datetime
    vulnerabilities: list[VulnerabilityOut] = []
    phase_runs: list[PhaseRunOut] = []

    model_config = {"from_attributes": True}


class JobListOut(BaseModel):
    id: int
    component: str
    status: str
    error: str | None
    created_at: datetime
    updated_at: datetime
    vuln_count: int = 0

    model_config = {"from_attributes": True}


class SettingsOut(BaseModel):
    max_concurrent_vuln_phases: int
    default_container_memory: str
    default_container_cpus: float
    max_containers: int

    model_config = {"from_attributes": True}


class SettingsUpdate(BaseModel):
    max_concurrent_vuln_phases: int | None = None
    default_container_memory: str | None = None
    default_container_cpus: float | None = None
    max_containers: int | None = None


class HostStatsOut(BaseModel):
    cpu_percent: float
    memory_percent: float
    memory_used_gb: float
    memory_total_gb: float
    docker_containers_running: int
    docker_containers_total: int
    disk_percent: float


class ArtifactContentOut(BaseModel):
    kind: str
    path: str
    content: str | None = None
    files: list[dict[str, Any]] = []


class RerunRequest(BaseModel):
    phase: str = Field(pattern="^(discover|docker|poc)$")
