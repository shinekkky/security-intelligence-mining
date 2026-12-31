"""字段级清洗：值规范化、类型转换、异常值处理。

这一层只做"值和类型"的事，不改变语义：
- 不做去重（去重在 deduplicator）
- 不映射标签（标签在 label_mapper）
- 不丢弃记录（丢弃/隔离由 validator 决定）
"""

from __future__ import annotations

import numpy as np
import pandas as pd

# 源数据中常见的"缺失"占位写法
_NULL_TOKENS = {"", "na", "n/a", "nan", "null", "none", "-", "?", "unknown"}


def strip_strings(df: pd.DataFrame) -> pd.DataFrame:
    """去掉字符串列的 BOM、首尾空白，并把占位符统一成缺失值。"""
    for col in df.columns:
        if df[col].dtype == object or isinstance(df[col].dtype, pd.StringDtype):
            s = df[col].astype("string").str.replace("﻿", "", regex=False).str.strip()
            lowered = s.str.lower()
            s = s.mask(lowered.isin(_NULL_TOKENS))
            df[col] = s
    return df


def to_float(series: pd.Series) -> pd.Series:
    """转 float64，并把 ±inf 变成 NaN（inf 会污染后续所有统计量）。"""
    out = pd.to_numeric(series, errors="coerce").astype("float64")
    return out.replace([np.inf, -np.inf], np.nan)


def to_nullable_int(series: pd.Series) -> pd.Series:
    out = pd.to_numeric(series, errors="coerce").astype("Float64")
    out = out.where(out == out.round())
    return out.astype("Int64")


def canonicalize_ip(series: pd.Series) -> pd.Series:
    """IP 规范化：去空白、转小写（IPv6 统一小写）、去 IPv4 映射前缀。"""
    s = series.astype("string").str.strip().str.lower()
    s = s.str.replace("::ffff:", "", regex=False)
    return s.mask(s.isin(_NULL_TOKENS))


def map_protocol(series: pd.Series, protocol_map: dict[str, str]) -> pd.Series:
    """协议统一为大写名称。源数据可能是 6/17/1 这类 IANA 编号。"""
    s = series.astype("string").str.strip()

    def _one(value: str | None) -> str | None:
        if value is None or value == "":
            return None
        as_num = value
        if as_num.endswith(".0"):  # 被当成浮点数读进来的 6 -> "6.0"
            as_num = as_num[:-2]
        if as_num in protocol_map:
            return protocol_map[as_num]
        return value.upper()

    return s.map(_one).astype("string")


def parse_timestamp(series: pd.Series, dayfirst: bool = False) -> pd.Series:
    """解析时间，兼容 CICFlowMeter 的多种写法。

    失败的条目变成 NaT，由 DQ05 规则捕获并隔离，不在清洗层静默丢弃。
    """
    s = series.astype("string").str.strip()
    s = s.mask(s.isin(_NULL_TOKENS))
    parsed = pd.to_datetime(s, format="mixed", dayfirst=dayfirst, errors="coerce")
    # 去掉时区，统一按 naive 时间处理（原始数据没有可靠时区信息）
    if isinstance(parsed.dtype, pd.DatetimeTZDtype):
        parsed = parsed.dt.tz_localize(None)
    # 固定精度，避免不同分块写出的 Parquet 时间类型不一致
    return parsed.astype("datetime64[ns]")
