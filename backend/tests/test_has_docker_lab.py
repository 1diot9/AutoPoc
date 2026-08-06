"""开源 PoC 前置：Docker 靶场判定。"""

from types import SimpleNamespace

from app.services.pipeline.util import has_docker_lab


def test_has_docker_lab_none() -> None:
    assert has_docker_lab(None) is False


def test_has_docker_lab_empty() -> None:
    assert (
        has_docker_lab(
            SimpleNamespace(
                target_url=None,
                container_id=None,
                container_name=None,
                host_port=None,
            )
        )
        is False
    )


def test_has_docker_lab_target_url() -> None:
    assert has_docker_lab(SimpleNamespace(target_url="http://127.0.0.1:8080")) is True


def test_has_docker_lab_container_id() -> None:
    assert has_docker_lab(SimpleNamespace(container_id="abc123")) is True


def test_has_docker_lab_container_name() -> None:
    assert has_docker_lab(SimpleNamespace(container_name="autopoc-cve-1")) is True


def test_has_docker_lab_host_port() -> None:
    assert has_docker_lab(SimpleNamespace(host_port=8080)) is True


def test_has_docker_lab_blank_strings_ignored() -> None:
    assert (
        has_docker_lab(
            SimpleNamespace(
                target_url="  ",
                container_id="",
                container_name=None,
                host_port=None,
            )
        )
        is False
    )
