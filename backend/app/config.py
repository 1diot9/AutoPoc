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
    codex_timeout_discover: int = 900
    codex_timeout_docker: int = 1800
    codex_timeout_poc: int = 2400
    max_concurrent_vuln_phases: int = 1
    default_container_memory: str = "1g"
    default_container_cpus: float = 1.0
    max_containers: int = 5
    target_host: str = "127.0.0.1"
    bypass_codex_sandbox: bool = True
    skip_git_repo_check: bool = True


settings = Settings()
DATA_DIR.mkdir(parents=True, exist_ok=True)
JOBS_DIR.mkdir(parents=True, exist_ok=True)
