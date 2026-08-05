"""自定义单文件产出模版 CRUD。"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException

from ..schemas import (
    CustomArtifactOut,
    CustomArtifactValidateIn,
    CustomArtifactValidateOut,
)
from ..services import custom_artifacts

router = APIRouter(prefix="/api/custom-artifacts", tags=["custom-artifacts"])


def _to_out(tpl: custom_artifacts.CustomArtifactTemplate) -> CustomArtifactOut:
    return CustomArtifactOut(**tpl.model_dump())


@router.get("", response_model=list[CustomArtifactOut])
def list_custom_artifacts():
    return [_to_out(t) for t in custom_artifacts.list_templates()]


@router.get("/{name}", response_model=CustomArtifactOut)
def get_custom_artifact(name: str):
    tpl = custom_artifacts.get_template(name)
    if not tpl:
        raise HTTPException(404, f"模版不存在：{name}")
    return _to_out(tpl)


@router.post("/validate", response_model=CustomArtifactValidateOut)
def validate_custom_artifact(body: CustomArtifactValidateIn):
    try:
        if body.data is not None:
            tpl = custom_artifacts.validate_template_dict(body.data)
        elif body.text is not None:
            tpl = custom_artifacts.parse_template_json(body.text)
        else:
            return CustomArtifactValidateOut(ok=False, error="请提供 text 或 data")
        return CustomArtifactValidateOut(ok=True, template=_to_out(tpl))
    except ValueError as exc:
        return CustomArtifactValidateOut(ok=False, error=str(exc))


@router.post("", response_model=CustomArtifactOut)
def create_custom_artifact(body: CustomArtifactValidateIn):
    try:
        if body.data is not None:
            tpl = custom_artifacts.validate_template_dict(body.data)
        elif body.text is not None:
            tpl = custom_artifacts.parse_template_json(body.text)
        else:
            raise HTTPException(400, "请提供 text 或 data")
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    if custom_artifacts.get_template(tpl.name):
        raise HTTPException(409, f"模版已存在：{tpl.name}，请用 PUT 更新")
    custom_artifacts.save_template(tpl)
    return _to_out(tpl)


@router.put("/{name}", response_model=CustomArtifactOut)
def update_custom_artifact(name: str, body: CustomArtifactValidateIn):
    try:
        if body.data is not None:
            tpl = custom_artifacts.validate_template_dict(body.data)
        elif body.text is not None:
            tpl = custom_artifacts.parse_template_json(body.text)
        else:
            raise HTTPException(400, "请提供 text 或 data")
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    if tpl.name != name.strip().lower():
        raise HTTPException(400, "JSON 中的 name 必须与路径一致")
    if not custom_artifacts.get_template(name):
        raise HTTPException(404, f"模版不存在：{name}")
    custom_artifacts.save_template(tpl)
    return _to_out(tpl)


@router.delete("/{name}")
def delete_custom_artifact(name: str):
    if not custom_artifacts.delete_template(name):
        raise HTTPException(404, f"模版不存在：{name}")
    return {"ok": True, "name": name.strip().lower()}
