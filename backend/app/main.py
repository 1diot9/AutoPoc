from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from .api import docker_api, jobs, shell, system, vulns
from .models import init_db

app = FastAPI(title="AutoPoc", version="0.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(jobs.router)
app.include_router(vulns.router)
app.include_router(docker_api.router)
app.include_router(system.router)
app.include_router(shell.router)


@app.on_event("startup")
def on_startup() -> None:
    init_db()


@app.get("/api/health")
def health():
    return {"ok": True, "version": "0.1.0"}
