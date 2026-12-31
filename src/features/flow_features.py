"""流级特征工程。

原则：**能用源数据就用源数据，不重复造轮子。**

CICFlowMeter 已经提供了 76 个统计量，其中 `Flow Bytes/s`、`Flow Packets/s`、
`Average Packet Size` 就是本项目要推导的 `byte_rate` / `packet_rate` /
`avg_packet_size`。再造一遍只会得到两列高度相关的特征，还会让特征重要性分析
失去意义。所以这里的逻辑是：

    源数据有这一列        -> 直接用，状态记为 source
    源数据有等价列        -> 不重复创建，状态记为 equivalent 并注明是哪一列
    两项都没有但输入齐全  -> 现场计算，状态记为 derived
    输入不全              -> 状态记为 unavailable，不填 0

最终每个特征的来源都能说清楚，这是后面做特征解释的前提。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

import numpy as np
import pandas as pd

from src.common.config import load_config

Compute = Callable[[pd.DataFrame, float], pd.Series]


def _div(num: pd.Series, den: pd.Series, eps: float) -> pd.Series:
    """安全除法：分母过小或缺失时返回 NaN。

    不返回 0：0 会让"没有反向流量"和"反向流量为 0 字节"变成同一个值，
    而下游模型会把它们当成同一类行为。
    """
    safe = den.where(den > eps)
    out = num / safe
    return out.replace([np.inf, -np.inf], np.nan)


def _add(df: pd.DataFrame, names: tuple[str, ...]) -> pd.Series:
    return df[list(names)].sum(axis=1, min_count=1)


@dataclass(frozen=True)
class FeatureSpec:
    name: str
    requires: tuple[str, ...]
    description: str
    compute: Compute | None = None
    equivalents: tuple[str, ...] = ()


@dataclass
class FeatureStatus:
    name: str
    status: str  # source / equivalent / derived / unavailable
    requires: tuple[str, ...] = ()
    note: str = ""
    null_rate: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "feature": self.name,
            "status": self.status,
            "requires": list(self.requires),
            "note": self.note,
            "null_rate": None if self.null_rate is None else round(self.null_rate, 6),
        }


@dataclass
class FlowFeatureReport:
    rows: int = 0
    features: list[FeatureStatus] = field(default_factory=list)
    clipped: dict[str, int] = field(default_factory=dict)
    dropped_zero_variance: list[str] = field(default_factory=list)

    @property
    def derived(self) -> list[str]:
        return [f.name for f in self.features if f.status == "derived"]

    @property
    def unavailable(self) -> list[str]:
        return [f.name for f in self.features if f.status == "unavailable"]

    def to_dict(self) -> dict[str, Any]:
        return {
            "rows": self.rows,
            "derived": self.derived,
            "unavailable": self.unavailable,
            "dropped_zero_variance": self.dropped_zero_variance,
            "clipped": self.clipped,
            "features": [f.to_dict() for f in self.features],
        }


FWD_PKTS = "total_fwd_packets"
BWD_PKTS = "total_backward_packets"
FWD_BYTES = "total_length_of_fwd_packets"
BWD_BYTES = "total_length_of_bwd_packets"
DURATION = "flow_duration"

SPECS: list[FeatureSpec] = [
    FeatureSpec(
        "total_packets", (FWD_PKTS, BWD_PKTS),
        "正反向数据包总数",
        lambda df, eps: _add(df, (FWD_PKTS, BWD_PKTS)),
        equivalents=("packet_count",),
    ),
    FeatureSpec(
        "total_bytes", (FWD_BYTES, BWD_BYTES),
        "正反向字节总数",
        lambda df, eps: _add(df, (FWD_BYTES, BWD_BYTES)),
        equivalents=("byte_count",),
    ),
    FeatureSpec(
        "packet_ratio", (FWD_PKTS, BWD_PKTS),
        "正向/反向包数比，反映通信方向",
        lambda df, eps: _div(df[FWD_PKTS], df[BWD_PKTS], eps),
    ),
    FeatureSpec(
        "byte_ratio", (FWD_BYTES, BWD_BYTES),
        "正向/反向字节比",
        lambda df, eps: _div(df[FWD_BYTES], df[BWD_BYTES], eps),
    ),
    FeatureSpec(
        "avg_packet_size", (FWD_BYTES, BWD_BYTES, FWD_PKTS, BWD_PKTS),
        "平均包大小 = 总字节 / 总包数",
        lambda df, eps: _div(
            _add(df, (FWD_BYTES, BWD_BYTES)), _add(df, (FWD_PKTS, BWD_PKTS)), eps
        ),
        equivalents=("average_packet_size",),
    ),
    FeatureSpec(
        "packet_rate", (FWD_PKTS, BWD_PKTS, DURATION),
        "包速率 = 包数 / 持续时间(秒)",
        lambda df, eps: _div(_add(df, (FWD_PKTS, BWD_PKTS)), df["_duration_s"], eps),
        equivalents=("flow_packets_s",),
    ),
    FeatureSpec(
        "byte_rate", (FWD_BYTES, BWD_BYTES, DURATION),
        "字节速率 = 字节数 / 持续时间(秒)",
        lambda df, eps: _div(_add(df, (FWD_BYTES, BWD_BYTES)), df["_duration_s"], eps),
        equivalents=("flow_bytes_s",),
    ),
    FeatureSpec(
        "fwd_packet_rate", (FWD_PKTS, DURATION),
        "正向包速率",
        lambda df, eps: _div(df[FWD_PKTS], df["_duration_s"], eps),
        equivalents=("fwd_packets_s",),
    ),
    FeatureSpec(
        "bwd_packet_rate", (BWD_PKTS, DURATION),
        "反向包速率",
        lambda df, eps: _div(df[BWD_PKTS], df["_duration_s"], eps),
        equivalents=("bwd_packets_s",),
    ),
    FeatureSpec(
        "duration_log", (DURATION,),
        "log(1 + 持续时间)，缓解长尾",
        lambda df, eps: np.log1p(df[DURATION].clip(lower=0)),
    ),
    FeatureSpec(
        "syn_ack_ratio", ("syn_flag_count", "ack_flag_count"),
        "SYN/ACK 标志比例，反映连接建立行为",
        lambda df, eps: _div(df["syn_flag_count"], df["ack_flag_count"], eps),
    ),
    FeatureSpec(
        "active_inactive_ratio", ("active_mean", "idle_mean"),
        "活跃时长/空闲时长，反映通信节奏",
        lambda df, eps: _div(df["active_mean"], df["idle_mean"], eps),
    ),
    FeatureSpec(
        "packet_size_cv", ("fwd_packet_length_std", "fwd_packet_length_mean"),
        "正向包大小变异系数，反映流量是否均匀",
        lambda df, eps: _div(
            df["fwd_packet_length_std"], df["fwd_packet_length_mean"], eps
        ),
    ),
    FeatureSpec(
        "iat_cv", ("flow_iat_std", "flow_iat_mean"),
        "包间隔变异系数，反映通信节奏是否规律",
        lambda df, eps: _div(df["flow_iat_std"], df["flow_iat_mean"], eps),
    ),
]


class FlowFeatureBuilder:
    def __init__(self, config: dict[str, Any] | None = None) -> None:
        cfg = (config or load_config("features")).get("flow", {})
        self.duration_divisor = 1e6 if cfg.get("duration_unit", "microseconds") == "microseconds" else 1.0
        self.eps = float(cfg.get("ratio_epsilon", 1e-9))
        self.log_transform = list(cfg.get("log_transform", []))
        self.clip_abs = float(cfg.get("clip_abs_value", 1e12))
        self.drop_zero_variance = bool(cfg.get("drop_zero_variance", True))

    def build(self, df: pd.DataFrame) -> tuple[pd.DataFrame, FlowFeatureReport]:
        report = FlowFeatureReport(rows=len(df))
        if df.empty:
            return df.copy(), report

        out = df.copy()
        if DURATION in out.columns:
            out["_duration_s"] = out[DURATION] / self.duration_divisor

        for spec in SPECS:
            if spec.name in out.columns:
                report.features.append(
                    FeatureStatus(spec.name, "source", spec.requires, "源数据已提供该列")
                )
                continue
            equivalent = next((e for e in spec.equivalents if e in out.columns), None)
            if equivalent:
                report.features.append(
                    FeatureStatus(
                        spec.name, "equivalent", spec.requires,
                        f"源数据已有等价列 {equivalent}，不重复创建",
                    )
                )
                continue
            missing = [r for r in spec.requires if r not in out.columns]
            if missing or spec.compute is None:
                report.features.append(
                    FeatureStatus(
                        spec.name, "unavailable", spec.requires,
                        "缺少输入字段: " + ", ".join(missing) if missing else "无法计算",
                    )
                )
                continue
            out[spec.name] = spec.compute(out, self.eps)
            report.features.append(
                FeatureStatus(spec.name, "derived", spec.requires, "本项目计算")
            )

        self._postprocess(out, report)
        out = out.drop(columns=["_duration_s"], errors="ignore")

        for status in report.features:
            if status.name in out.columns:
                status.null_rate = float(out[status.name].isna().mean())
        return out, report

    # ------------------------------------------------------------------
    def _postprocess(self, df: pd.DataFrame, report: FlowFeatureReport) -> None:
        for name in self.log_transform:
            if name not in df.columns or f"{name}_log" in df.columns:
                continue
            series = df[name]
            if not pd.api.types.is_numeric_dtype(series):
                continue
            df[f"{name}_log"] = np.log1p(series.clip(lower=0))

        # 截断极端值并记录次数，而不是悄悄改数据
        derived_cols = report.derived
        for col in derived_cols:
            if col not in df.columns:
                continue
            series = df[col]
            over = series.abs() > self.clip_abs
            if bool(over.any()):
                report.clipped[col] = int(over.sum())
                df[col] = series.clip(-self.clip_abs, self.clip_abs)

        if self.drop_zero_variance:
            for col in list(derived_cols):
                if col in df.columns and df[col].nunique(dropna=True) <= 1:
                    df.drop(columns=[col], inplace=True)
                    report.dropped_zero_variance.append(col)


def build_flow_features(
    df: pd.DataFrame, config: dict[str, Any] | None = None
) -> tuple[pd.DataFrame, FlowFeatureReport]:
    return FlowFeatureBuilder(config).build(df)
