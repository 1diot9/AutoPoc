"""当 Docker 容器已被清理时，按 docker/ 产物自动重建靶场。"""
from __future__ import annotations

import json
import logging
import subprocess
from pathlib import Path
from typing import Any

from docker.errors import ImageNotFound, NotFound
from docker.models.containers import Container

from .compose_restart import iter_compose_files
from .docker_service import build_target_url, cpus_to_nano, docker_service
from .paths import docker_dir
from .pipeline.util import lab_container_naming, load_json_file

logger = logging.getLogger(__name__)

_COMPOSE_EXACT = frozenset(
    {"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"}
)
_COMPOSE_UP_TIMEOUT = 600


class LabRecreateError(RuntimeError):
    """靶场重建失败（缺产物 / 构建失败等）。"""


def _score_compose(path: Path, work: Path) -> tuple[int, int, int, str]:
    name = path.name.lower()
    exact = 0 if name in _COMPOSE_EXACT else 1
    base_penalty = 1 if "base" in name else 0
    try:
        depth = len(path.relative_to(work).parts)
    except ValueError:
        depth = 99
    return (exact, base_penalty, depth, str(path))


def find_lab_compose_file(work: Path) -> Path | None:
    """选取最适合 `compose up` 的主 compose 文件。"""
    candidates = iter_compose_files(work)
    if not candidates:
        return None
    return sorted(candidates, key=lambda p: _score_compose(p, work))[0]


def find_lab_dockerfile(work: Path) -> Path | None:
    for rel in ("build/Dockerfile", "Dockerfile"):
        path = work / rel
        if path.is_file():
            return path
    try:
        found = sorted(
            (p for p in work.rglob("Dockerfile") if p.is_file()),
            key=lambda p: (len(p.relative_to(work).parts), str(p)),
        )
    except OSError:
        return None
    return found[0] if found else None


def _load_limits(work: Path) -> tuple[str | None, float | None]:
    meta = load_json_file(work / "limits.json") or {}
    memory = meta.get("memory")
    cpus = meta.get("cpus")
    mem_s = str(memory) if memory else None
    cpu_f: float | None = None
    if cpus is not None:
        try:
            cpu_f = float(cpus)
        except (TypeError, ValueError):
            cpu_f = None
    return mem_s, cpu_f


def _naming_for_vuln(work: Path, identifier: str | None, vuln_id: int) -> dict[str, str]:
    vuln_meta = load_json_file(work / "vuln.json") or {}
    naming = vuln_meta.get("naming")
    if isinstance(naming, dict) and naming.get("compose_project"):
        return {
            "slug": str(naming.get("slug") or ""),
            "prefix": str(naming.get("prefix") or naming["compose_project"]),
            "app": str(naming.get("app") or naming["compose_project"]),
            "compose_project": str(naming["compose_project"]),
        }
    return lab_container_naming(identifier, vuln_id)


def _container_by_exact_name(name: str) -> Container | None:
    name = (name or "").strip().lstrip("/")
    if not name:
        return None
    try:
        c = docker_service.client.containers.get(name)
        if (c.name or "").lstrip("/") == name:
            return c
    except NotFound:
        pass
    # name filter 是子串匹配，再精确过滤
    for c in docker_service.client.containers.list(all=True, filters={"name": name}):
        if (c.name or "").lstrip("/") == name:
            return c
    return None


def _port_bindings(
    *,
    host_port: int | None,
    container_port: int | None,
    jdwp_host: int | None,
    jdwp_container: int | None,
    inspect_host: int | None,
    inspect_container: int | None,
    debugpy_host: int | None,
    debugpy_container: int | None,
) -> dict[str, tuple[str, int]]:
    """docker SDK ports: {\"8080/tcp\": (\"127.0.0.1\", 18080)}."""
    ports: dict[str, tuple[str, int]] = {}

    def _add(cport: int | None, hport: int | None) -> None:
        if cport is None or hport is None:
            return
        ports[f"{int(cport)}/tcp"] = ("127.0.0.1", int(hport))

    _add(container_port, host_port)
    _add(jdwp_container, jdwp_host)
    _add(inspect_container, inspect_host)
    _add(debugpy_container, debugpy_host)
    return ports


def _compose_up(*, compose_file: Path, project: str) -> None:
    cmd = [
        "docker",
        "compose",
        "-p",
        project,
        "-f",
        str(compose_file),
        "up",
        "-d",
        "--build",
        "--remove-orphans",
    ]
    logger.info("[lab_recreate] %s", " ".join(cmd))
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(compose_file.parent),
            capture_output=True,
            text=True,
            timeout=_COMPOSE_UP_TIMEOUT,
            check=False,
        )
    except FileNotFoundError as exc:
        raise LabRecreateError("未找到 docker / docker compose 命令") from exc
    except subprocess.TimeoutExpired as exc:
        raise LabRecreateError(f"docker compose up 超时（>{_COMPOSE_UP_TIMEOUT}s）") from exc
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        raise LabRecreateError(
            f"docker compose up 失败（exit {proc.returncode}）：{detail[:2000]}"
        )


def _ensure_image(image: str, dockerfile: Path | None) -> str:
    """确保镜像可用：本地已有 → 跳过；否则 Dockerfile 构建；再否则 pull。"""
    try:
        docker_service.client.images.get(image)
        return image
    except ImageNotFound:
        pass
    except NotFound:
        pass

    if dockerfile is not None:
        logger.info("[lab_recreate] build image %s from %s", image, dockerfile)
        try:
            docker_service.build_image(path=str(dockerfile.parent), tag=image)
            return image
        except Exception as exc:  # noqa: BLE001
            raise LabRecreateError(f"构建镜像失败（{image}）：{exc}") from exc

    try:
        docker_service.ensure_image(image)
        return image
    except Exception as exc:  # noqa: BLE001
        raise LabRecreateError(
            f"镜像不存在且无法拉取（{image}）；docker/ 下也无可用 Dockerfile：{exc}"
        ) from exc


def _jdwp_java_opts(jdwp_container_port: int | None) -> dict[str, str]:
    """单容器重建时注入 JDWP。

    老版本漏洞靶场多为 Java 8：``address=*:PORT`` 会直接起不来，需 ``address=PORT``。
    """
    if jdwp_container_port is None:
        return {}
    port = int(jdwp_container_port)
    return {
        "JAVA_OPTS": (
            f"-agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address={port}"
        )
    }


def _run_single(
    *,
    image: str,
    name: str,
    identifier: str | None,
    ports: dict[str, tuple[str, int]],
    memory: str | None,
    cpus: float | None,
    environment: dict[str, str] | None = None,
) -> Container:
    existing = _container_by_exact_name(name)
    if existing is not None:
        # 旧容器残留：删掉后重建，避免端口/配置漂移
        try:
            existing.remove(force=True)
        except Exception as exc:  # noqa: BLE001
            raise LabRecreateError(f"无法删除同名旧容器 {name}：{exc}") from exc

    labels = {"autopoc": "1"}
    if identifier:
        labels["autopoc.vuln"] = identifier

    nano = cpus_to_nano(cpus) if cpus is not None else None
    # docker SDK: ports values can be (host_ip, host_port)
    return docker_service.client.containers.run(
        image=image,
        name=name,
        ports=ports or None,
        environment=environment or {},
        labels=labels,
        detach=True,
        restart_policy={"Name": "no"},
        mem_limit=memory or None,
        nano_cpus=nano,
    )


def _resolve_primary_container(
    *,
    container_name: str | None,
    identifier: str | None,
    naming: dict[str, str],
) -> Container:
    for candidate in (container_name, naming.get("app")):
        if not candidate:
            continue
        c = _container_by_exact_name(candidate)
        if c is not None:
            return c

    if identifier:
        labeled = docker_service.client.containers.list(
            all=True,
            filters={"label": ["autopoc=1", f"autopoc.vuln={identifier}"]},
        )
        # 优先非 sidecar（名称不含额外 -mysql 等时仍可能多容器；取与 naming.app 最接近的）
        app = naming.get("app") or ""
        for c in labeled:
            if (c.name or "").lstrip("/") == app:
                return c
        if labeled:
            labeled.sort(key=lambda c: (c.name or "", c.id))
            return labeled[0]

    raise LabRecreateError("重建后未找到主容器，请检查 compose / 容器命名")


def _persist_env_json(work: Path, updates: dict[str, Any]) -> None:
    path = work / "env.json"
    meta: dict[str, Any] = {}
    if path.is_file():
        try:
            meta = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(meta, dict):
                meta = {}
        except (OSError, json.JSONDecodeError):
            meta = {}
    meta.update(updates)
    path.write_text(json.dumps(meta, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def recreate_and_start(
    *,
    job_id: int,
    vuln_id: int,
    identifier: str | None,
    image: str | None,
    container_name: str | None,
    host_port: int | None,
    container_port: int | None,
    jdwp_host_port: int | None,
    jdwp_container_port: int | None,
    inspect_host_port: int | None,
    inspect_container_port: int | None,
    debugpy_host_port: int | None,
    debugpy_container_port: int | None,
    memory_limit: str | None,
    cpu_limit: float | None,
) -> dict[str, Any]:
    """按 docker/ 目录产物重建靶场并启动，返回主容器元数据。"""
    if not docker_service.ping():
        raise LabRecreateError("docker unavailable")

    work = docker_dir(job_id, vuln_id)
    naming = _naming_for_vuln(work, identifier, vuln_id)
    name = (container_name or naming.get("app") or "").strip()
    if not name:
        raise LabRecreateError("缺少 container_name，无法重建")

    # 1) 若同名容器仍在，直接启动并复用
    existing = _container_by_exact_name(name)
    if existing is not None:
        if existing.status != "running":
            existing.start()
            existing.reload()
        return {
            "container_id": existing.id,
            "container_name": existing.name,
            "status": existing.status,
            "image": image,
            "recreated": False,
            "reused_by_name": True,
        }

    compose_file = find_lab_compose_file(work)
    dockerfile = find_lab_dockerfile(work)
    lim_mem, lim_cpu = _load_limits(work)
    memory = memory_limit or lim_mem
    cpus = cpu_limit if cpu_limit is not None else lim_cpu

    if compose_file is not None:
        project = naming.get("compose_project") or name
        _compose_up(compose_file=compose_file, project=project)
    else:
        img = (image or "").strip()
        if not img and dockerfile is not None:
            img = f"autopoc/{naming.get('slug') or f'v{vuln_id}'}:latest"
        if not img:
            raise LabRecreateError(
                "容器已不存在，且 docker/ 下无 compose / 可用镜像名 / Dockerfile，"
                "请重新运行 docker 阶段"
            )
        _ensure_image(img, dockerfile)
        ports = _port_bindings(
            host_port=host_port,
            container_port=container_port,
            jdwp_host=jdwp_host_port,
            jdwp_container=jdwp_container_port,
            inspect_host=inspect_host_port,
            inspect_container=inspect_container_port,
            debugpy_host=debugpy_host_port,
            debugpy_container=debugpy_container_port,
        )
        if not ports:
            raise LabRecreateError("缺少端口映射信息（host_port/container_port），无法重建")
        _run_single(
            image=img,
            name=name,
            identifier=identifier,
            ports=ports,
            memory=memory,
            cpus=cpus,
            environment=_jdwp_java_opts(jdwp_container_port),
        )
        image = img

    primary = _resolve_primary_container(
        container_name=name,
        identifier=identifier,
        naming=naming,
    )
    if primary.status != "running":
        primary.start()
        primary.reload()

    # 从运行中的容器回填镜像 tag（若有）
    resolved_image = image
    try:
        tags = primary.image.tags if primary.image else []
        if tags:
            resolved_image = tags[0]
    except Exception:  # noqa: BLE001
        pass

    result = {
        "container_id": primary.id,
        "container_name": (primary.name or name).lstrip("/"),
        "status": primary.status,
        "image": resolved_image,
        "recreated": True,
        "reused_by_name": False,
        "target_url": build_target_url(host_port),
    }
    try:
        _persist_env_json(
            work,
            {
                "container_id": result["container_id"],
                "container_name": result["container_name"],
                "status": result["status"],
                "image": resolved_image,
                "accepted": True,
                **({"target_url": result["target_url"]} if result["target_url"] else {}),
            },
        )
    except OSError as exc:
        logger.warning("[lab_recreate] 写入 env.json 失败: %s", exc)
    return result
