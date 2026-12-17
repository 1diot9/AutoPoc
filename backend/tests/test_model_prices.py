"""config/model_prices.json 读写与计价公式。"""

from __future__ import annotations

import json
from pathlib import Path

from app.services.model_prices import load_catalog, save_catalog, usage_cost_usd


def test_usage_cost_cached_is_subset_of_input() -> None:
    # 1e6 输入里 2e5 为缓存，另有 1e5 输出；单价 1 / 0.1 / 2
    cost = usage_cost_usd(
        input_tokens=1_000_000,
        output_tokens=100_000,
        cached_tokens=200_000,
        input_per_million=1,
        output_per_million=2,
        cached_per_million=0.1,
    )
    assert abs(cost - 1.02) < 1e-9


def test_save_and_load_roundtrip(tmp_path: Path) -> None:
    path = tmp_path / "model_prices.json"
    saved = save_catalog(
        [
            {"model": "gpt-5.4", "input": 1.25, "output": 10, "cached": 0.125},
            {"model": "  demo-mini  ", "input": 0, "output": 0.5, "cached": 0},
        ],
        path,
    )
    assert saved["currency"] == "USD"
    assert saved["unit"] == "per_million"
    assert [row["model"] for row in saved["models"]] == ["gpt-5.4", "demo-mini"]
    loaded = load_catalog(path)
    assert loaded["error"] is None
    assert loaded["models"][0]["cached"] == 0.125
    text = path.read_text(encoding="utf-8")
    assert text.endswith("\n")
    assert json.loads(text)["models"][1]["output"] == 0.5


def test_duplicate_model_rejected(tmp_path: Path) -> None:
    path = tmp_path / "model_prices.json"
    try:
        save_catalog(
            [
                {"model": "A", "input": 1, "output": 1, "cached": 1},
                {"model": "a", "input": 2, "output": 2, "cached": 2},
            ],
            path,
        )
    except ValueError as exc:
        assert "重复" in str(exc)
    else:
        raise AssertionError("duplicate model should fail")
    assert not path.exists()


def test_corrupt_file_does_not_wipe(tmp_path: Path) -> None:
    path = tmp_path / "model_prices.json"
    path.write_text("{", encoding="utf-8")
    loaded = load_catalog(path)
    assert loaded["models"] == []
    assert loaded["error"]
    assert path.read_text(encoding="utf-8") == "{"
