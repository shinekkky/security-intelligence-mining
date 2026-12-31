"""配置加载与路径解析。

所有模块都从这里读配置，保证"标准"只有一份来源。
"""

from __future__ import annotations

import os
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

PROJECT_ROOT = Path(__file__).resolve().parents[2]
CONFIG_DIR = PROJECT_ROOT / "configs"

_NON_ALNUM = re.compile(r"[^a-z0-9]+")


def norm_key(name: str) -> str:
    """列名/标签规范化键。

    "Total Fwd Packets" -> "total_fwd_packets"
    "Flow Bytes/s"      -> "flow_bytes_s"
    " Source IP "       -> "source_ip"
    """
    return _NON_ALNUM.sub("_", str(name).strip().lower()).strip("_")


@lru_cache(maxsize=None)
def load_config(name: str) -> dict[str, Any]:
    path = CONFIG_DIR / f"{name}.yaml"
    if not path.exists():
        raise FileNotFoundError(f"配置文件不存在: {path}")
    with path.open("r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    if not isinstance(data, dict):
        raise ValueError(f"配置文件格式错误（顶层必须是映射）: {path}")
    return data


def schema_config() -> dict[str, Any]:
    return load_config("schema")


def labels_config() -> dict[str, Any]:
    return load_config("labels")


def data_sources_config() -> dict[str, Any]:
    return load_config("data_sources")


def get_source(source_id: str) -> dict[str, Any]:
    """读取单个数据源配置，未登记直接报错，避免来源不明的数据进入管道。"""
    cfg = data_sources_config()
    sources = cfg.get("sources", {})
    if source_id not in sources:
        raise KeyError(
            f"数据源 {source_id!r} 未在 configs/data_sources.yaml 登记。"
            f"已登记: {sorted(sources)}"
        )
    merged = dict(cfg.get("defaults", {}))
    merged.update(sources[source_id])
    merged["source_id"] = source_id
    return merged


def data_root() -> Path:
    """数据根目录，可用 SECINTEL_DATA_DIR 环境变量覆盖（便于放大数据盘）。"""
    root = os.environ.get("SECINTEL_DATA_DIR")
    return Path(root) if root else PROJECT_ROOT / "data"


def path_for(*parts: str) -> Path:
    p = data_root().joinpath(*parts)
    p.mkdir(parents=True, exist_ok=True)
    return p


def reports_root() -> Path:
    p = PROJECT_ROOT / "reports"
    p.mkdir(parents=True, exist_ok=True)
    return p


def duckdb_path() -> Path:
    """分析库位置。默认 data/security.duckdb。"""
    env = os.environ.get("SECINTEL_DB")
    if env:
        p = Path(env)
        p.parent.mkdir(parents=True, exist_ok=True)
        return p
    root = data_root()
    root.mkdir(parents=True, exist_ok=True)
    return root / "security.duckdb"
