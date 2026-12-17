"""仓库内模型单价：config/model_prices.json，随 Git 提交。

单价单位是美元 / 百万 token。缓存 token 视为输入的子集：
未命中部分按 input，命中部分按 cached，输出按 output。

示例：input=1、cached=0.1、output=2（美元/百万），
1_000_000 输入其中 200_000 为缓存、另有 100_000 输出
→ 0.8 + 0.02 + 0.2 = 1.02 美元。
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from ..config import ROOT_DIR

CURRENCY = "USD"
UNIT = "per_million"
PER_MILLION = 1_000_000
MAX_MODELS = 100
MAX_PRICE = 100_000.0

PRICES_PATH = ROOT_DIR / "config" / "model_prices.json"


def prices_path() -> Path:
    return PRICES_PATH


def empty_catalog() -> dict[str, Any]:
    return {"currency": CURRENCY, "unit": UNIT, "models": []}


def usage_cost_usd(
    *,
    input_tokens: int,
    output_tokens: int,
    cached_tokens: int,
    input_per_million: float,
    output_per_million: float,
    cached_per_million: float,
) -> float:
    """缓存 ⊆ 输入。没有输入拆分时 cached 仍按缓存价单独计。"""
    inp = max(0, int(input_tokens or 0))
    out = max(0, int(output_tokens or 0))
    cached = max(0, int(cached_tokens or 0))
    cached_used = min(cached, inp) if inp > 0 else cached
    fresh = max(0, inp - cached_used)
    return (
        fresh * float(input_per_million)
        + cached_used * float(cached_per_million)
        + out * float(output_per_million)
    ) / PER_MILLION


def _as_price(value: Any, *, field: str, model: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"模型 {model}: {field} 必须是非负数字")
    number = float(value)
    if number != number or number in (float("inf"), float("-inf")):
        raise ValueError(f"模型 {model}: {field} 不是有效数字")
    if number < 0 or number > MAX_PRICE:
        raise ValueError(f"模型 {model}: {field} 必须在 0–{int(MAX_PRICE)}")
    return round(number, 8)


def normalize_models(raw: Any) -> list[dict[str, Any]]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ValueError("models 必须是数组")
    if len(raw) > MAX_MODELS:
        raise ValueError(f"模型价格最多 {MAX_MODELS} 条")
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in raw:
        if not isinstance(item, dict):
            raise ValueError("每条价格必须是对象")
        model = str(item.get("model") or "").strip()
        if not model:
            raise ValueError("模型名不能为空")
        if len(model) > 128 or any(ch in model for ch in "\r\n\t"):
            raise ValueError(f"模型名不合法: {model[:32]}")
        key = model.casefold()
        if key in seen:
            raise ValueError(f"重复的模型名: {model}")
        seen.add(key)
        out.append(
            {
                "model": model,
                "input": _as_price(item.get("input", 0), field="输入单价", model=model),
                "output": _as_price(item.get("output", 0), field="输出单价", model=model),
                "cached": _as_price(item.get("cached", 0), field="缓存单价", model=model),
            }
        )
    return out


def load_catalog(path: Path | None = None) -> dict[str, Any]:
    """读配置。文件不存在时返回空表；JSON 损坏时带 error，不覆盖文件。"""
    target = path or prices_path()
    if not target.is_file():
        data = empty_catalog()
        data["error"] = None
        return data
    try:
        text = target.read_text(encoding="utf-8")
        parsed = json.loads(text) if text.strip() else {}
    except (OSError, json.JSONDecodeError) as exc:
        data = empty_catalog()
        data["error"] = f"无法解析 {target.name}: {exc}"
        return data
    if not isinstance(parsed, dict):
        data = empty_catalog()
        data["error"] = f"{target.name} 根节点必须是对象"
        return data
    try:
        models = normalize_models(parsed.get("models") or [])
    except ValueError as exc:
        data = empty_catalog()
        data["error"] = str(exc)
        return data
    return {
        "currency": CURRENCY,
        "unit": UNIT,
        "models": models,
        "error": None,
    }


def save_catalog(models: list[dict[str, Any]], path: Path | None = None) -> dict[str, Any]:
    normalized = normalize_models(models)
    target = path or prices_path()
    payload = {"currency": CURRENCY, "unit": UNIT, "models": normalized}
    target.parent.mkdir(parents=True, exist_ok=True)
    blob = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    tmp = target.with_suffix(target.suffix + ".tmp")
    tmp.write_text(blob, encoding="utf-8")
    os.replace(tmp, target)
    saved = dict(payload)
    saved["error"] = None
    return saved
