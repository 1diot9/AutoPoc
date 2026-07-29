from __future__ import annotations

import json
import socket
from typing import Any

import docker
from docker.errors import DockerException, NotFound
from docker.models.containers import Container

from ..config import settings


class DockerService:
    def __init__(self) -> None:
        self._client: docker.DockerClient | None = None

    @property
    def client(self) -> docker.DockerClient:
        if self._client is None:
            self._client = docker.from_env()
        return self._client

    def ping(self) -> bool:
        try:
            self.client.ping()
            return True
        except DockerException:
            return False

    def find_free_port(self) -> int:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            return int(sock.getsockname()[1])

    def is_port_in_use(self, port: int, host: str = "127.0.0.1") -> bool:
        """检测宿主机端口是否已被占用。"""
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.5)
            try:
                sock.connect((host, port))
                return True
            except (ConnectionRefusedError, TimeoutError, OSError):
                return False

    def get_container_ports(self, container_id: str) -> list[int]:
        """获取容器当前绑定的宿主机端口列表（不含调试端口，仅供参考）。"""
        c = self.get_container(container_id)
        if c is None:
            return []
        ports_info = c.attrs.get("NetworkSettings", {}).get("Ports") or {}
        result: list[int] = []
        for bindings in ports_info.values():
            if not bindings:
                continue
            for b in bindings:
                hp = b.get("HostPort")
                if hp:
                    try:
                        result.append(int(hp))
                    except ValueError:
                        pass
        return result

    def get_container(self, container_id: str) -> Container | None:
        try:
            return self.client.containers.get(container_id)
        except NotFound:
            return None

    def container_status(self, container_id: str | None) -> str:
        if not container_id:
            return "absent"
        c = self.get_container(container_id)
        if c is None:
            return "absent"
        return c.status

    @staticmethod
    def _format_ports(ports: dict[str, Any] | None) -> list[str]:
        if not ports:
            return []
        mapped: list[str] = []
        for container_port, bindings in ports.items():
            # 去掉协议后缀，如 8080/tcp → 8080
            cport = str(container_port).split("/", 1)[0]
            if not bindings:
                mapped.append(cport)
                continue
            for binding in bindings:
                host_port = binding.get("HostPort") or "?"
                mapped.append(f"{host_port}→{cport}")
        return mapped

    def list_autopoc_containers(self, *, running_only: bool = False) -> list[dict[str, Any]]:
        containers = self.client.containers.list(
            all=not running_only,
            filters={"label": "autopoc=1"},
        )
        result = []
        for c in containers:
            labels = dict(c.labels or {})
            ports = c.attrs.get("NetworkSettings", {}).get("Ports") or {}
            result.append(
                {
                    "id": c.id,
                    "short_id": c.short_id,
                    "name": c.name,
                    "status": c.status,
                    "image": c.image.tags[0] if c.image.tags else c.image.short_id,
                    "ports": self._format_ports(ports),
                    "labels": labels,
                    "vuln_identifier": labels.get("autopoc.vuln") or None,
                    "created": c.attrs.get("Created"),
                }
            )
        return result

    def count_running(self) -> tuple[int, int]:
        all_c = self.client.containers.list(all=True, filters={"label": "autopoc=1"})
        running = [c for c in all_c if c.status == "running"]
        return len(running), len(all_c)

    def is_autopoc_container(self, container_id: str) -> bool:
        c = self.get_container(container_id)
        if c is None:
            return False
        labels = c.labels or {}
        return labels.get("autopoc") == "1"

    def start(self, container_id: str) -> str:
        c = self.client.containers.get(container_id)
        if c.status != "running":
            c.start()
        c.reload()
        return c.status

    def stop(self, container_id: str) -> str:
        c = self.client.containers.get(container_id)
        if c.status == "running":
            c.stop(timeout=10)
        c.reload()
        return c.status

    def stop_many(self, container_ids: list[str]) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        for cid in container_ids:
            try:
                if not self.is_autopoc_container(cid):
                    results.append(
                        {"id": cid, "status": "skipped", "error": "not an autopoc container"}
                    )
                    continue
                status = self.stop(cid)
                results.append({"id": cid, "status": status, "error": None})
            except NotFound:
                results.append({"id": cid, "status": "absent", "error": "not found"})
            except Exception as exc:  # noqa: BLE001
                results.append({"id": cid, "status": "error", "error": str(exc)})
        return results

    def remove(self, container_id: str, force: bool = True) -> None:
        c = self.get_container(container_id)
        if c is not None:
            c.remove(force=force)

    def run_container(
        self,
        *,
        image: str,
        name: str,
        ports: dict[str, int],
        env: dict[str, str] | None = None,
        command: str | list[str] | None = None,
        memory: str | None = None,
        nano_cpus: int | None = None,
        labels: dict[str, str] | None = None,
        volumes: dict[str, dict[str, str]] | None = None,
        detach: bool = True,
    ) -> Container:
        merged_labels = {"autopoc": "1", **(labels or {})}
        kwargs: dict[str, Any] = {
            "image": image,
            "name": name,
            "ports": ports,
            "environment": env or {},
            "labels": merged_labels,
            "detach": detach,
            "restart_policy": {"Name": "no"},
        }
        if command is not None:
            kwargs["command"] = command
        if memory:
            kwargs["mem_limit"] = memory
        if nano_cpus is not None:
            kwargs["nano_cpus"] = nano_cpus
        if volumes:
            kwargs["volumes"] = volumes
        return self.client.containers.run(**kwargs)

    def ensure_image(self, image: str) -> None:
        try:
            self.client.images.get(image)
        except NotFound:
            self.client.images.pull(image)

    def build_image(self, path: str, tag: str) -> str:
        image, _logs = self.client.images.build(path=path, tag=tag, rm=True)
        return tag if image.tags else image.id

    def exec_create_interactive(self, container_id: str, cmd: list[str] | None = None):
        api = self.client.api
        c = self.client.containers.get(container_id)
        if c.status != "running":
            raise RuntimeError(f"container {container_id} is not running")
        exec_id = api.exec_create(
            container_id,
            cmd or ["/bin/sh"],
            stdin=True,
            tty=True,
            stdout=True,
            stderr=True,
        )["Id"]
        sock = api.exec_start(exec_id, socket=True, tty=True)
        return sock

    def stats_summary(self) -> dict[str, Any]:
        running, total = self.count_running()
        return {"docker_containers_running": running, "docker_containers_total": total}

    def load_env_meta(self, meta_path: str) -> dict[str, Any]:
        with open(meta_path, encoding="utf-8") as f:
            return json.load(f)


docker_service = DockerService()


def cpus_to_nano(cpus: float) -> int:
    return int(cpus * 1e9)


def build_target_url(host_port: int | None, scheme: str = "http") -> str | None:
    if host_port is None:
        return None
    return f"{scheme}://{settings.target_host}:{host_port}"
