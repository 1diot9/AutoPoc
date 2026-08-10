#!/usr/bin/env python3
"""Smoke test: API health + DB init + optional docker ping."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BACKEND = ROOT / "backend"
sys.path.insert(0, str(BACKEND))

from app.models import init_db, SessionLocal, ComponentJob  # noqa: E402
from app.services.docker_service import docker_service  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from app.main import app  # noqa: E402


def main() -> int:
    init_db()
    client = TestClient(app)
    r = client.get("/api/health")
    assert r.status_code == 200 and r.json()["ok"]
    r = client.get("/api/jobs")
    assert r.status_code == 200
    r = client.get("/api/system/stats")
    assert r.status_code == 200
    with SessionLocal() as db:
        count = db.query(ComponentJob).count()
    print(f"ok health jobs={count} docker_ping={docker_service.ping()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
