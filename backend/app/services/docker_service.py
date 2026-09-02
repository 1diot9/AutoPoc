from __future__ import annotations

import json
import re
import socket
from typing import Any

import docker
from docker.errors import DockerException, NotFound
from docker.models.containers import Container

from ..config import settings

# 跑分清镜像时：不删这些常见底座（除非 tag 里带漏洞 slug）
_SHARED_BASE_IMAGE_RE = re.compile(
    r"^(?:docker\.io/library/|library/)?"
    r"(?:mysql|mariadb|postgres|postgresql|redis|mongo|mongodb|"
    r"elasticsearch|rabbitmq|zookeeper|nginx|memcached|busybox|alpine|"
    r"ubuntu|debian|centos|node|python|openjdk|eclipse-temurin)"
    r"(?:[:@]|$)",
    re.IGNORECASE,
)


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

    def find_free_port(self, host: str = "127.0.0.1") -> int:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind((host, 0))
            return int(sock.getsockname()[1])

    def allocate_free_ports(self, count: int, *, host: str = "127.0.0.1") -> list[int]:
        """同时预留多个空闲端口，避免批量分配时撞车。"""
        if count <= 0:
            return []
        socks: list[socket.socket] = []
        ports: list[int] = []
        try:
            for _ in range(count):
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.bind((host, 0))
                ports.append(int(sock.getsockname()[1]))
                socks.append(sock)
            return ports
        finally:
            for sock in socks:
                try:
                    sock.close()
                except OSError:
                    pass

    def is_port_in_use(self, port: int, host: str = "127.0.0.1") -> bool:
        """检测宿主机端口是否已被占用（bind 失败或已有监听均可判定）。"""
        port = int(port)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            try:
                sock.bind((host, port))
            except OSError:
                return True
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.3)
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

    def list_containers_for_vuln(
        self,
        *,
        identifier: str | None = None,
        primary_container_id: str | None = None,
    ) -> list[Container]:
        """收集某漏洞相关的全部容器（主服务 + 附属 DB/compose 等）。

        来源：
        1. label ``autopoc=1`` + ``autopoc.vuln=<identifier>``
        2. 显式 ``primary_container_id``（env.json 记录的主容器）
        3. 与已收集容器同属一个 ``com.docker.compose.project`` 的容器
           （仅 ``autopoc=1`` 或名称以 ``autopoc`` 开头，避免误伤外部项目）

        不做共享网络扩展：多套靶场常共用 ``autopoc-net``，会误收其它漏洞的容器。
        """
        by_id: dict[str, Container] = {}

        def _add(c: Container | None) -> None:
            if c is None:
                return
            by_id[c.id] = c

        if identifier:
            labeled = self.client.containers.list(
                all=True,
                filters={
                    "label": [
                        "autopoc=1",
                        f"autopoc.vuln={identifier}",
                    ]
                },
            )
            for c in labeled:
                _add(c)

        if primary_container_id:
            _add(self.get_container(primary_container_id))

        # Compose 项目整组：n8n + postgres 等
        compose_projects: set[str] = set()
        for c in list(by_id.values()):
            labels = c.labels or {}
            project = labels.get("com.docker.compose.project")
            if project:
                compose_projects.add(project)
        for project in compose_projects:
            for c in self.client.containers.list(
                all=True,
                filters={"label": f"com.docker.compose.project={project}"},
            ):
                labels = c.labels or {}
                if labels.get("autopoc") == "1" or (c.name or "").startswith("autopoc"):
                    _add(c)

        return list(by_id.values())

    def stop_for_vuln(
        self,
        *,
        identifier: str | None = None,
        primary_container_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """停止某漏洞相关的全部容器（含 MySQL/Postgres 等附属容器）。"""
        containers = self.list_containers_for_vuln(
            identifier=identifier,
            primary_container_id=primary_container_id,
        )
        if not containers and primary_container_id:
            # 主容器已不存在时仍返回可追踪结果
            return [
                {
                    "id": primary_container_id,
                    "name": None,
                    "status": "absent",
                    "error": "not found",
                }
            ]

        results: list[dict[str, Any]] = []
        # 先停非 compose 依赖方无关；统一按名称排序保证日志稳定
        containers.sort(key=lambda c: (c.name or "", c.id))
        for c in containers:
            try:
                labels = c.labels or {}
                if labels.get("autopoc") != "1" and not (c.name or "").startswith("autopoc"):
                    results.append(
                        {
                            "id": c.id,
                            "name": c.name,
                            "status": "skipped",
                            "error": "not an autopoc container",
                        }
                    )
                    continue
                if c.status == "running":
                    c.stop(timeout=10)
                    c.reload()
                results.append(
                    {
                        "id": c.id,
                        "name": c.name,
                        "status": c.status,
                        "error": None,
                    }
                )
            except NotFound:
                results.append(
                    {"id": c.id, "name": getattr(c, "name", None), "status": "absent", "error": "not found"}
                )
            except Exception as exc:  # noqa: BLE001
                results.append(
                    {
                        "id": c.id,
                        "name": getattr(c, "name", None),
                        "status": "error",
                        "error": str(exc),
                    }
                )
        return results

    def remove(self, container_id: str, force: bool = True) -> None:
        c = self.get_container(container_id)
        if c is not None:
            c.remove(force=force)

    def remove_for_vuln(
        self,
        *,
        identifier: str | None = None,
        primary_container_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """强制删除某漏洞相关的全部容器（主服务 + 附属）。"""
        containers = self.list_containers_for_vuln(
            identifier=identifier,
            primary_container_id=primary_container_id,
        )
        results: list[dict[str, Any]] = []
        containers.sort(key=lambda c: (c.name or "", c.id))
        for c in containers:
            try:
                labels = c.labels or {}
                if labels.get("autopoc") != "1" and not (c.name or "").startswith("autopoc"):
                    results.append(
                        {
                            "id": c.id,
                            "name": c.name,
                            "status": "skipped",
                            "error": "not an autopoc container",
                        }
                    )
                    continue
                name = c.name
                cid = c.id
                c.remove(force=True)
                results.append(
                    {"id": cid, "name": name, "status": "removed", "error": None}
                )
            except NotFound:
                results.append(
                    {
                        "id": getattr(c, "id", None),
                        "name": getattr(c, "name", None),
                        "status": "absent",
                        "error": "not found",
                    }
                )
            except Exception as exc:  # noqa: BLE001
                results.append(
                    {
                        "id": getattr(c, "id", None),
                        "name": getattr(c, "name", None),
                        "status": "error",
                        "error": str(exc),
                    }
                )
        return results

    @staticmethod
    def _is_shared_base_image(ref: str, slugs: set[str]) -> bool:
        """官方底座镜像：无漏洞 slug 时跳过，避免误删公共依赖。"""
        text = (ref or "").strip().lower()
        if not text:
            return False
        if any(s and s.lower() in text for s in slugs):
            return False
        # 去掉 digest / tag 只看仓库名
        bare = text.split("@", 1)[0]
        return bool(_SHARED_BASE_IMAGE_RE.match(bare))

    def list_containers_matching_slugs(self, slugs: set[str]) -> list[Container]:
        """名称含 slug 且以 autopoc 开头的容器（含历史 benchmark 前缀）。"""
        needles = {s.strip().lower() for s in slugs if s and s.strip()}
        if not needles:
            return []
        out: list[Container] = []
        for c in self.client.containers.list(all=True):
            name = (c.name or "").lower()
            if not name.startswith("autopoc"):
                continue
            if any(n in name for n in needles):
                out.append(c)
        return out

    def remove_images_by_refs(
        self,
        refs: set[str],
        *,
        force: bool = True,
    ) -> list[dict[str, Any]]:
        """按 repo:tag / id 删除镜像；已占用则 force 尝试。"""
        results: list[dict[str, Any]] = []
        seen: set[str] = set()
        for ref in sorted(r for r in refs if r and str(r).strip()):
            key = str(ref).strip()
            if key in seen:
                continue
            seen.add(key)
            try:
                img = self.client.images.get(key)
            except NotFound:
                results.append(
                    {"ref": key, "id": None, "status": "absent", "error": None}
                )
                continue
            except Exception as exc:  # noqa: BLE001
                results.append(
                    {"ref": key, "id": None, "status": "error", "error": str(exc)}
                )
                continue
            img_id = img.id
            tags = list(img.tags or [])
            try:
                self.client.images.remove(img_id, force=force, noprune=False)
                results.append(
                    {
                        "ref": key,
                        "id": img_id,
                        "tags": tags,
                        "status": "removed",
                        "error": None,
                    }
                )
            except Exception as exc:  # noqa: BLE001
                results.append(
                    {
                        "ref": key,
                        "id": img_id,
                        "tags": tags,
                        "status": "error",
                        "error": str(exc),
                    }
                )
        return results

    def find_image_refs_matching_slugs(self, slugs: set[str]) -> set[str]:
        """本地镜像 tag / RepoTags 含 slug 的引用（优先 tag，否则 id）。"""
        needles = {s.strip().lower() for s in slugs if s and s.strip()}
        if not needles:
            return set()
        found: set[str] = set()
        for img in self.client.images.list(all=True):
            tags = list(img.tags or [])
            matched_tags = [
                t for t in tags if any(n in t.lower() for n in needles)
            ]
            if matched_tags:
                found.update(matched_tags)
                continue
            # 无 tag 时看 RepoDigests / Id 字符串（少见）
            attrs = img.attrs or {}
            digests = attrs.get("RepoDigests") or []
            blob = " ".join(str(x) for x in digests).lower()
            if any(n in blob for n in needles):
                found.add(img.id)
        return found

    def purge_lab_images_for_benchmark(
        self,
        *,
        slugs: set[str],
        image_refs: set[str],
        identifiers: list[str] | None = None,
        primary_container_ids: list[str | None] | None = None,
    ) -> dict[str, Any]:
        """跑分队列项开跑前：停删相关 autopoc 容器，再删漏洞对应镜像，强制冷启动。

        - 删除 env/DB 记录的主镜像（跳过无 slug 的官方底座）
        - 删除 tag 含漏洞 slug 的本地镜像
        - 顺带清掉同 slug 的历史 autopoc / autopoc-bm* 容器
        """
        if not self.ping():
            return {
                "ok": False,
                "error": "docker unavailable",
                "containers_removed": [],
                "images_removed": [],
                "images_skipped": [],
                "images_deleted_count": 0,
            }

        containers_removed: list[dict[str, Any]] = []
        # 1) 按漏洞 identifier 清源靶场容器
        for i, ident in enumerate(identifiers or []):
            primary = None
            if primary_container_ids and i < len(primary_container_ids):
                primary = primary_container_ids[i]
            try:
                containers_removed.extend(
                    self.remove_for_vuln(
                        identifier=ident,
                        primary_container_id=primary,
                    )
                )
            except Exception as exc:  # noqa: BLE001
                containers_removed.append(
                    {
                        "id": None,
                        "name": ident,
                        "status": "error",
                        "error": str(exc),
                    }
                )

        # 2) 名称含 slug 的残留（含旧 benchmark 前缀）
        seen_cids = {r.get("id") for r in containers_removed if r.get("id")}
        for c in self.list_containers_matching_slugs(slugs):
            if c.id in seen_cids:
                continue
            try:
                name = c.name
                cid = c.id
                c.remove(force=True)
                containers_removed.append(
                    {"id": cid, "name": name, "status": "removed", "error": None}
                )
                seen_cids.add(cid)
            except NotFound:
                continue
            except Exception as exc:  # noqa: BLE001
                containers_removed.append(
                    {
                        "id": getattr(c, "id", None),
                        "name": getattr(c, "name", None),
                        "status": "error",
                        "error": str(exc),
                    }
                )

        # 3) 汇总待删镜像
        to_remove: set[str] = set()
        skipped: list[dict[str, str]] = []
        for ref in image_refs:
            r = str(ref or "").strip()
            if not r:
                continue
            if self._is_shared_base_image(r, slugs):
                skipped.append({"ref": r, "reason": "shared_base"})
                continue
            to_remove.add(r)
        to_remove |= self.find_image_refs_matching_slugs(slugs)

        images_removed = self.remove_images_by_refs(to_remove, force=True)
        return {
            "ok": True,
            "error": None,
            "slugs": sorted(slugs),
            "containers_removed": containers_removed,
            "images_removed": images_removed,
            "images_skipped": skipped,
            "images_deleted_count": sum(
                1 for x in images_removed if x.get("status") == "removed"
            ),
        }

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

    def build_image(self, path: str, tag: str, dockerfile: str | None = None) -> str:
        kwargs: dict[str, Any] = {"path": path, "tag": tag, "rm": True}
        if dockerfile:
            kwargs["dockerfile"] = dockerfile
        image, _logs = self.client.images.build(**kwargs)
        return tag if image.tags else image.id

    def prune_images(
        self,
        *,
        dangling_only: bool = True,
        max_bytes: int | None = None,
    ) -> dict[str, Any]:
        """清理未使用镜像。

        dangling_only=True  → 仅悬空镜像（``<none>:<none>``）
        dangling_only=False → 所有未被任何容器引用的镜像（含带 tag）
        max_bytes           → 仅删除 Size 严格小于该值的镜像；None/≤0 表示不限体积
        """
        if not max_bytes or max_bytes <= 0:
            result = self.client.images.prune(filters={"dangling": dangling_only})
            deleted = result.get("ImagesDeleted") or []
            reclaimed = int(result.get("SpaceReclaimed") or 0)
            return {
                "deleted_count": len(deleted),
                "deleted": deleted,
                "space_reclaimed": reclaimed,
            }

        referenced: set[str] = set()
        for container in self.client.containers.list(all=True):
            attrs = container.attrs or {}
            image_id = attrs.get("Image")
            if image_id:
                referenced.add(str(image_id))
            try:
                if container.image and container.image.id:
                    referenced.add(container.image.id)
            except Exception:  # noqa: BLE001
                pass

        deleted: list[dict[str, Any]] = []
        reclaimed = 0
        # 大镜像优先跳过；同轮多次 list 避免删子镜像后父镜像状态漂移带来的误删，按当前快照处理即可
        for img in self.client.images.list(all=True):
            img_id = img.id
            if not img_id or img_id in referenced:
                continue
            tags = list(img.tags or [])
            if dangling_only and tags:
                continue
            attrs = img.attrs or {}
            size = int(attrs.get("Size") or 0)
            if size >= max_bytes:
                continue
            try:
                self.client.images.remove(img_id, force=False, noprune=False)
            except Exception:  # noqa: BLE001
                # 仍被其他镜像层依赖或竞态占用时跳过
                continue
            entry: dict[str, Any] = {"Deleted": img_id}
            if tags:
                entry["Untagged"] = tags[0]
            deleted.append(entry)
            reclaimed += size
        return {
            "deleted_count": len(deleted),
            "deleted": deleted,
            "space_reclaimed": reclaimed,
        }

    def prune_build_cache(self) -> dict[str, Any]:
        """清理 Docker 构建缓存（builder cache）。"""
        result = self.client.api.prune_builds()
        caches = result.get("CachesDeleted") or []
        reclaimed = int(result.get("SpaceReclaimed") or 0)
        return {
            "deleted_count": len(caches),
            "space_reclaimed": reclaimed,
        }

    def prune_volumes(self) -> dict[str, Any]:
        """清理未被任何容器引用的本地 Volume（``docker volume prune``）。

        仍被容器（含已停止）挂载的卷不会删除。
        """
        result = self.client.volumes.prune()
        deleted = result.get("VolumesDeleted") or []
        reclaimed = int(result.get("SpaceReclaimed") or 0)
        return {
            "deleted_count": len(deleted),
            "deleted": deleted,
            "space_reclaimed": reclaimed,
        }

    def remove_stopped_autopoc_containers(self) -> dict[str, Any]:
        """强制删除已停止的 autopoc 容器，便于后续回收其镜像。

        仅处理非 running 状态且带 ``autopoc=1`` 的容器。
        """
        removed: list[dict[str, str]] = []
        errors: list[dict[str, str]] = []
        for c in self.client.containers.list(all=True, filters={"label": "autopoc=1"}):
            if c.status == "running":
                continue
            try:
                name = c.name or c.short_id
                cid = c.id
                c.remove(force=True)
                removed.append({"id": cid, "name": name})
            except Exception as exc:  # noqa: BLE001
                errors.append(
                    {
                        "id": getattr(c, "id", "") or "",
                        "name": getattr(c, "name", "") or "",
                        "error": str(exc),
                    }
                )
        return {"removed_count": len(removed), "removed": removed, "errors": errors}

    def image_disk_usage(self) -> dict[str, Any]:
        """汇总本机 Docker 镜像占用（供清理前后对照）。"""
        images = self.client.images.list(all=True)
        total_bytes = 0
        dangling = 0
        for img in images:
            # VirtualSize 在新版可能缺失，回退 Size
            attrs = img.attrs or {}
            size = int(attrs.get("Size") or 0)
            total_bytes += size
            if not img.tags:
                dangling += 1
        return {
            "image_count": len(images),
            "dangling_count": dangling,
            "total_bytes": total_bytes,
            "total_mb": round(total_bytes / (1024 * 1024), 2),
            "total_gb": round(total_bytes / (1024**3), 2),
        }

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
