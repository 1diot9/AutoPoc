"""当 Docker 容器已被清理时，按 docker/ 产物自动重建靶场。"""
from __future__ import annotations

import json
import logging
import re
import subprocess
import time
from pathlib import Path
from typing import Any

from docker.errors import ImageNotFound, NotFound
from docker.models.containers import Container

from .compose_restart import iter_compose_files
from .docker_service import build_target_url, cpus_to_nano, docker_service
from .lab_ports import (
    extract_compose_host_ports,
    looks_like_port_conflict,
    resolve_host_port_conflicts,
    rewrite_compose_host_ports,
)
from .paths import docker_dir

logger = logging.getLogger(__name__)

_COMPOSE_EXACT = frozenset(
    {"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"}
)
_COMPOSE_UP_TIMEOUT = 600
# start 后短暂等待，捕获「启动即崩」（如 JDWP 重复注入）
_START_SETTLE_SECONDS = 1.5


class LabRecreateError(RuntimeError):
    """靶场重建失败（缺产物 / 构建失败等）。"""


def image_ref_repository(ref: str) -> str:
    """去掉 tag / digest，得到仓库名（小写）。"""
    raw = (ref or "").strip()
    if not raw:
        return ""
    name = raw.split("@", 1)[0]
    parts = name.split("/")
    last = parts[-1]
    if ":" in last:
        parts[-1] = last.rsplit(":", 1)[0]
    return "/".join(parts).casefold()


def is_host_local_image_ref(ref: str) -> bool:
    """AutoPoc 本机构建标签（autopoc-cve-… / autopoc/…），不能从 Docker Hub pull。"""
    repo = image_ref_repository(ref)
    if not repo or repo == "scratch":
        return False
    return repo.startswith("autopoc-") or repo.startswith("autopoc/")


def dockerfile_from_refs(text: str) -> list[str]:
    """解析 Dockerfile 中的 FROM 镜像（含 --platform 等 flag）。"""
    refs: list[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if not line.upper().startswith("FROM"):
            continue
        tokens = line[4:].strip().split()
        while tokens and tokens[0].startswith("--"):
            tokens.pop(0)
        if tokens:
            refs.append(tokens[0])
    return refs


def _image_exists_locally(ref: str) -> bool:
    name = (ref or "").strip()
    if not name:
        return False
    try:
        docker_service.client.images.get(name)
        return True
    except (ImageNotFound, NotFound):
        return False
    except Exception:  # noqa: BLE001
        return False


def missing_unpullable_from_refs(text: str) -> list[str]:
    """FROM 指向本机私有标签且本地没有该镜像时，返回这些 FROM。"""
    missing: list[str] = []
    seen: set[str] = set()
    for ref in dockerfile_from_refs(text):
        if not is_host_local_image_ref(ref):
            continue
        if _image_exists_locally(ref):
            continue
        key = image_ref_repository(ref) or ref
        if key in seen:
            continue
        seen.add(key)
        missing.append(ref)
    return missing


def _unportable_from_message(refs: list[str]) -> str:
    shown = ", ".join(refs[:4])
    return (
        f"Dockerfile 的 FROM 指向本机私有镜像（{shown}），"
        "新机器上不存在，也不会出现在 Docker Hub。"
        "请重新跑 docker 阶段，写成可移植配方：FROM 公开镜像并在 Dockerfile 内安装依赖"
        "（或提供可一键执行的 start.sh / compose）。"
    )


_COPY_BUILD_PREFIX = re.compile(
    r"^\s*COPY\s+(?:--from=\S+\s+)*build/",
    re.IGNORECASE | re.MULTILINE,
)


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


def find_lab_start_script(work: Path) -> Path | None:
    """一键启动脚本：docker/start.sh 或 docker/build/start.sh。"""
    for rel in ("start.sh", "build/start.sh"):
        path = work / rel
        if path.is_file():
            return path
    return None


def ensure_lab_dockerfile(work: Path, image: str | None = None) -> Path | None:
    """保证 docker/ 有 Dockerfile。已有则原样返回；否则按镜像写一行 ``FROM repo:tag``。"""
    existing = find_lab_dockerfile(work)
    if existing is not None:
        return existing
    img = (image or "").strip()
    if not img:
        env_path = work / "env.json"
        if env_path.is_file():
            try:
                meta = json.loads(env_path.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                meta = None
            if isinstance(meta, dict):
                raw = meta.get("image")
                if isinstance(raw, str):
                    img = raw.strip()
    if not img or "\n" in img or "\r" in img or len(img) > 512:
        return None
    if is_host_local_image_ref(img):
        # 本机构建标签不可 pull，写 FROM 只会让异机启动去 Docker Hub 碰壁
        return None
    path = work / "Dockerfile"
    try:
        path.write_text(f"FROM {img}\n", encoding="utf-8")
    except OSError:
        return None
    return path


def _load_limits(work: Path) -> tuple[str | None, float | None]:
    from .pipeline.util import load_json_file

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
    from .pipeline.util import lab_container_naming, load_json_file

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


def _run_start_script(*, script: Path) -> None:
    cmd = ["bash", script.name]
    logger.info("[lab_recreate] cwd=%s %s", script.parent, " ".join(cmd))
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(script.parent),
            capture_output=True,
            text=True,
            timeout=_COMPOSE_UP_TIMEOUT,
            check=False,
        )
    except FileNotFoundError as exc:
        raise LabRecreateError("未找到 bash，无法执行 start.sh") from exc
    except subprocess.TimeoutExpired as exc:
        raise LabRecreateError(f"start.sh 超时（>{_COMPOSE_UP_TIMEOUT}s）") from exc
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        raise LabRecreateError(
            f"start.sh 失败（exit {proc.returncode}）：{detail[:2000]}"
        )


def _build_lab_image(*, work: Path, dockerfile: Path, tag: str) -> None:
    """在正确的 build context 下构建。build/Dockerfile 若 COPY build/… 则以 docker/ 为上下文。"""
    try:
        text = dockerfile.read_text(encoding="utf-8", errors="replace")
    except OSError:
        text = ""
    try:
        rel = dockerfile.relative_to(work)
    except ValueError:
        rel = Path(dockerfile.name)
    use_work_ctx = rel.parts[:1] == ("build",) and bool(_COPY_BUILD_PREFIX.search(text))
    if use_work_ctx:
        path = str(work)
        df = str(rel).replace("\\", "/")
    else:
        path = str(dockerfile.parent)
        df = dockerfile.name
    logger.info("[lab_recreate] build image %s context=%s dockerfile=%s", tag, path, df)
    docker_service.build_image(path=path, tag=tag, dockerfile=df)


def _ensure_image(image: str, dockerfile: Path | None, *, work: Path) -> str:
    """确保镜像可用：本地已有 → 跳过；否则 Dockerfile 构建；再否则 pull（仅公开镜像）。"""
    if _image_exists_locally(image):
        return image

    if dockerfile is not None:
        try:
            text = dockerfile.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            raise LabRecreateError(f"无法读取 Dockerfile（{dockerfile}）：{exc}") from exc
        missing = missing_unpullable_from_refs(text)
        if missing:
            raise LabRecreateError(_unportable_from_message(missing))
        logger.info("[lab_recreate] build image %s from %s", image, dockerfile)
        try:
            _build_lab_image(work=work, dockerfile=dockerfile, tag=image)
            return image
        except LabRecreateError:
            raise
        except Exception as exc:  # noqa: BLE001
            hint = ""
            err = str(exc)
            if "pull access denied" in err.lower() or "repository does not exist" in err.lower():
                hint = "（FROM 很可能写了本机私有 autopoc-* 标签，新机器无法从 Docker Hub 拉取）"
            raise LabRecreateError(f"构建镜像失败（{image}）：{exc}{hint}") from exc

    if is_host_local_image_ref(image):
        raise LabRecreateError(
            f"env.json 的 image「{image}」是本机构建标签，新机器上没有且不可从 Docker Hub 拉取。"
            "docker/ 下需要可移植 Dockerfile、compose 或 start.sh。"
        )

    try:
        docker_service.ensure_image(image)
        return image
    except Exception as exc:  # noqa: BLE001
        raise LabRecreateError(
            f"镜像不存在且无法拉取（{image}）；docker/ 下也无可用 Dockerfile：{exc}"
        ) from exc


def _image_already_has_jdwp(image: str) -> bool:
    """镜像 ENV 已含 JDWP 时勿再注入，否则 JVM 报 agent twice 直接退出。"""
    try:
        img = docker_service.client.images.get(image)
    except (ImageNotFound, NotFound):
        return False
    env_list = (img.attrs or {}).get("Config", {}).get("Env") or []
    blob = "\n".join(str(x) for x in env_list).lower()
    return "jdwp" in blob or "agentlib:jdwp" in blob


def _jdwp_java_opts(image: str, jdwp_container_port: int | None) -> dict[str, str]:
    """单容器重建时按需注入 JDWP。

    仅当镜像未自带 JDWP 时注入。老版本 Java 8 靶场用 ``address=PORT``
   （``address=*:PORT`` 在 Java 8 上会起不来）。
    """
    if jdwp_container_port is None:
        return {}
    if _image_already_has_jdwp(image):
        return {}
    port = int(jdwp_container_port)
    return {
        "JAVA_OPTS": (
            f"-agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address={port}"
        )
    }


def _runtime_bind_volumes(work: Path) -> dict[str, dict[str, str]]:
    """识别 docker/runtime 下的约定 bind mount。

    Tomcat 类靶场常见布局（如 CVE-2024-50379）：
      runtime/ROOT → /usr/local/tomcat/webapps/ROOT
      runtime/work → /usr/local/tomcat/work
    """
    runtime = work / "runtime"
    if not runtime.is_dir():
        return {}
    volumes: dict[str, dict[str, str]] = {}
    root = runtime / "ROOT"
    work_dir = runtime / "work"
    if root.is_dir():
        volumes[str(root.resolve())] = {
            "bind": "/usr/local/tomcat/webapps/ROOT",
            "mode": "rw",
        }
    if work_dir.is_dir():
        volumes[str(work_dir.resolve())] = {
            "bind": "/usr/local/tomcat/work",
            "mode": "rw",
        }
    return volumes


def _container_tail_logs(container: Container, *, n: int = 40) -> str:
    try:
        raw = container.logs(tail=n)
        text = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else str(raw)
        return text.strip()
    except Exception:  # noqa: BLE001
        return ""


def _wait_running(container: Container, *, settle: float = _START_SETTLE_SECONDS) -> str:
    """start 后短暂等待再读状态，避免把「启动即崩」误报成 running。"""
    container.reload()
    if container.status == "running" and settle > 0:
        time.sleep(settle)
        container.reload()
    return container.status


def _run_single(
    *,
    image: str,
    name: str,
    identifier: str | None,
    ports: dict[str, tuple[str, int]],
    memory: str | None,
    cpus: float | None,
    environment: dict[str, str] | None = None,
    volumes: dict[str, dict[str, str]] | None = None,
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
    kwargs: dict[str, Any] = {
        "image": image,
        "name": name,
        "ports": ports or None,
        "environment": environment or {},
        "labels": labels,
        "detach": True,
        "restart_policy": {"Name": "no"},
        "mem_limit": memory or None,
        "nano_cpus": nano,
    }
    if volumes:
        kwargs["volumes"] = volumes
    # docker SDK: ports values can be (host_ip, host_port)
    return docker_service.client.containers.run(**kwargs)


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


def _apply_compose_port_mapping(compose_file: Path, mapping: dict[int, int]) -> int:
    if not mapping:
        return 0
    try:
        text = compose_file.read_text(encoding="utf-8")
    except OSError as exc:
        raise LabRecreateError(f"读取 compose 失败（{compose_file}）：{exc}") from exc
    new_text, n = rewrite_compose_host_ports(text, mapping)
    if n <= 0 or new_text == text:
        return 0
    try:
        compose_file.write_text(new_text, encoding="utf-8")
    except OSError as exc:
        raise LabRecreateError(f"写回 compose 端口失败（{compose_file}）：{exc}") from exc
    logger.info(
        "[lab_recreate] 已改写 compose 端口 %s 处：%s",
        n,
        ", ".join(f"{o}→{n_}" for o, n_ in mapping.items()),
    )
    return n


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
    force_recreate: bool = False,
) -> dict[str, Any]:
    """按 docker/ 目录产物重建靶场并启动，返回主容器元数据。

    宿主机端口冲突时自动换空闲端口，改写 compose（如有）并回写 env.json。
    """
    if not docker_service.ping():
        raise LabRecreateError("docker unavailable")

    work = docker_dir(job_id, vuln_id)
    naming = _naming_for_vuln(work, identifier, vuln_id)
    name = (container_name or naming.get("app") or "").strip()
    if not name:
        raise LabRecreateError("缺少 container_name，无法重建")

    compose_file = find_lab_compose_file(work)
    start_script = find_lab_start_script(work)
    compose_ports: list[int] = []
    if compose_file is not None:
        try:
            compose_ports = extract_compose_host_ports(
                compose_file.read_text(encoding="utf-8")
            )
        except OSError:
            compose_ports = []

    updated_ports, port_mapping, port_changes = resolve_host_port_conflicts(
        host_port=host_port,
        jdwp_host_port=jdwp_host_port,
        inspect_host_port=inspect_host_port,
        debugpy_host_port=debugpy_host_port,
        extra_ports=compose_ports,
    )
    host_port = updated_ports["host_port"]
    jdwp_host_port = updated_ports["jdwp_host_port"]
    inspect_host_port = updated_ports["inspect_host_port"]
    debugpy_host_port = updated_ports["debugpy_host_port"]
    ports_remapped = bool(port_mapping)
    if ports_remapped:
        # 已有容器的端口映射写死在创建参数里，必须重建才能换端口
        force_recreate = True
        logger.info(
            "[lab_recreate] 端口冲突，自动更换：%s",
            "; ".join(port_changes) or str(port_mapping),
        )

    # 1) 同名容器仍在：尝试启动；若启动后立刻退出则删掉重建
    existing = _container_by_exact_name(name)
    if existing is not None and not force_recreate:
        try:
            if existing.status != "running":
                existing.start()
            status = _wait_running(existing)
            if status == "running":
                return {
                    "container_id": existing.id,
                    "container_name": (existing.name or name).lstrip("/"),
                    "status": status,
                    "image": image,
                    "recreated": False,
                    "reused_by_name": True,
                    "ports_remapped": False,
                    "port_changes": [],
                    "host_port": host_port,
                    "jdwp_host_port": jdwp_host_port,
                    "inspect_host_port": inspect_host_port,
                    "debugpy_host_port": debugpy_host_port,
                    "target_url": build_target_url(host_port),
                }
            logger.warning(
                "[lab_recreate] 同名容器 %s 启动后状态=%s，将删除并重建",
                name,
                status,
            )
        except Exception as exc:  # noqa: BLE001
            # 常见：宿主机端口已被其它进程占用
            if looks_like_port_conflict(str(exc)):
                logger.warning(
                    "[lab_recreate] 复用同名容器时端口冲突，将换端口重建: %s", exc
                )
                updated_ports, port_mapping, port_changes = resolve_host_port_conflicts(
                    host_port=host_port,
                    jdwp_host_port=jdwp_host_port,
                    inspect_host_port=inspect_host_port,
                    debugpy_host_port=debugpy_host_port,
                    extra_ports=compose_ports,
                    force_all=True,
                )
                host_port = updated_ports["host_port"]
                jdwp_host_port = updated_ports["jdwp_host_port"]
                inspect_host_port = updated_ports["inspect_host_port"]
                debugpy_host_port = updated_ports["debugpy_host_port"]
                ports_remapped = bool(port_mapping)
            else:
                logger.warning("[lab_recreate] 复用同名容器失败，将重建: %s", exc)
        try:
            existing.remove(force=True)
        except Exception as exc:  # noqa: BLE001
            raise LabRecreateError(f"无法删除故障容器 {name}：{exc}") from exc
    elif existing is not None and force_recreate:
        try:
            existing.remove(force=True)
        except Exception as exc:  # noqa: BLE001
            raise LabRecreateError(f"无法删除旧容器 {name}：{exc}") from exc

    dockerfile = find_lab_dockerfile(work)
    if not (image and _image_exists_locally(image)):
        for df in sorted(work.rglob("Dockerfile")):
            if not df.is_file() or df.is_symlink():
                continue
            try:
                text = df.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            missing = missing_unpullable_from_refs(text)
            if missing:
                raise LabRecreateError(_unportable_from_message(missing))
    lim_mem, lim_cpu = _load_limits(work)
    memory = memory_limit or lim_mem
    cpus = cpu_limit if cpu_limit is not None else lim_cpu

    def _start_lab(*, mapping: dict[int, int]) -> Container:
        if start_script is not None:
            if compose_file is not None and mapping:
                _apply_compose_port_mapping(compose_file, mapping)
            _run_start_script(script=start_script)
        elif compose_file is not None:
            _apply_compose_port_mapping(compose_file, mapping)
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
            _ensure_image(img, dockerfile, work=work)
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
                raise LabRecreateError(
                    "缺少端口映射信息（host_port/container_port），无法重建"
                )
            volumes = _runtime_bind_volumes(work)
            _run_single(
                image=img,
                name=name,
                identifier=identifier,
                ports=ports,
                memory=memory,
                cpus=cpus,
                environment=_jdwp_java_opts(img, jdwp_container_port),
                volumes=volumes or None,
            )
        return _resolve_primary_container(
            container_name=name,
            identifier=identifier,
            naming=naming,
        )

    try:
        primary = _start_lab(mapping=port_mapping)
    except LabRecreateError as exc:
        if not looks_like_port_conflict(str(exc)):
            raise
        # 检测漏报或竞态：强制全部换端口再试一次
        logger.warning("[lab_recreate] 启动遇端口冲突，强制换端口重试: %s", exc)
        if compose_file is not None:
            try:
                compose_ports = extract_compose_host_ports(
                    compose_file.read_text(encoding="utf-8")
                )
            except OSError:
                pass
        updated_ports, port_mapping, port_changes = resolve_host_port_conflicts(
            host_port=host_port,
            jdwp_host_port=jdwp_host_port,
            inspect_host_port=inspect_host_port,
            debugpy_host_port=debugpy_host_port,
            extra_ports=compose_ports,
            force_all=True,
        )
        host_port = updated_ports["host_port"]
        jdwp_host_port = updated_ports["jdwp_host_port"]
        inspect_host_port = updated_ports["inspect_host_port"]
        debugpy_host_port = updated_ports["debugpy_host_port"]
        ports_remapped = True
        # 清掉可能半拉起的同名容器
        leftover = _container_by_exact_name(name)
        if leftover is not None:
            try:
                leftover.remove(force=True)
            except Exception:  # noqa: BLE001
                pass
        primary = _start_lab(mapping=port_mapping)

    # 单容器重建时记录最终 image tag
    if compose_file is None:
        img_used = (image or "").strip()
        if not img_used and dockerfile is not None:
            img_used = f"autopoc/{naming.get('slug') or f'v{vuln_id}'}:latest"
        if img_used:
            image = img_used

    if primary.status != "running":
        primary.start()
    status = _wait_running(primary)
    if status != "running":
        tail = _container_tail_logs(primary)
        detail = f"重建后容器状态为 {status}"
        if tail:
            detail = f"{detail}：\n{tail[-1500:]}"
        raise LabRecreateError(detail)

    # 从运行中的容器回填镜像 tag（若有）
    resolved_image = image
    try:
        tags = primary.image.tags if primary.image else []
        if tags:
            resolved_image = tags[0]
    except Exception:  # noqa: BLE001
        pass

    target_url = build_target_url(host_port)
    result = {
        "container_id": primary.id,
        "container_name": (primary.name or name).lstrip("/"),
        "status": status,
        "image": resolved_image,
        "recreated": True,
        "reused_by_name": False,
        "ports_remapped": ports_remapped,
        "port_changes": port_changes,
        "host_port": host_port,
        "jdwp_host_port": jdwp_host_port,
        "inspect_host_port": inspect_host_port,
        "debugpy_host_port": debugpy_host_port,
        "target_url": target_url,
    }
    env_updates: dict[str, Any] = {
        "container_id": result["container_id"],
        "container_name": result["container_name"],
        "status": result["status"],
        "image": resolved_image,
        "accepted": True,
    }
    if host_port is not None:
        env_updates["host_port"] = host_port
    if jdwp_host_port is not None:
        env_updates["jdwp_host_port"] = jdwp_host_port
    if inspect_host_port is not None:
        env_updates["inspect_host_port"] = inspect_host_port
    if debugpy_host_port is not None:
        env_updates["debugpy_host_port"] = debugpy_host_port
    if target_url:
        env_updates["target_url"] = target_url
    try:
        _persist_env_json(work, env_updates)
    except OSError as exc:
        logger.warning("[lab_recreate] 写入 env.json 失败: %s", exc)
    return result
