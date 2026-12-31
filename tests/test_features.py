"""流级特征工程测试。"""

from __future__ import annotations

import numpy as np
import pandas as pd
import pytest

from src.features.flow_features import FlowFeatureBuilder, build_flow_features


def _frame(**overrides) -> pd.DataFrame:
    base = {
        "total_fwd_packets": [10.0, 5.0, 0.0],
        "total_backward_packets": [4.0, 0.0, 0.0],   # 第 2、3 行没有反向流量
        "total_length_of_fwd_packets": [500.0, 200.0, 0.0],
        "total_length_of_bwd_packets": [200.0, 0.0, 0.0],
        "flow_duration": [1_000_000.0, 0.0, 500.0],  # 微秒，第 2 行为 0
        "syn_flag_count": [1.0, 1.0, 0.0],
        "ack_flag_count": [2.0, 0.0, 0.0],
        "active_mean": [100.0, 0.0, 10.0],
        "idle_mean": [50.0, 0.0, 0.0],
        "fwd_packet_length_std": [10.0, 1.0, 0.0],
        "fwd_packet_length_mean": [50.0, 40.0, 0.0],
        "flow_iat_std": [5.0, 0.0, 1.0],
        "flow_iat_mean": [100.0, 0.0, 2.0],
    }
    base.update(overrides)
    return pd.DataFrame(base)


def test_derives_totals_and_rates():
    out, report = build_flow_features(_frame())

    assert out["total_packets"].tolist() == [14.0, 5.0, 0.0]
    assert out["total_bytes"].tolist() == [700.0, 200.0, 0.0]
    # 14 包 / 1 秒
    assert out["packet_rate"].iloc[0] == pytest.approx(14.0)
    # 700 字节 / 1 秒
    assert out["byte_rate"].iloc[0] == pytest.approx(700.0)
    assert "total_packets" in report.derived
    assert not report.unavailable


def test_division_by_zero_yields_nan_not_zero_or_inf():
    # 关掉零方差剔除：3 行小样本里这些比值天然只有一个取值
    cfg = {"flow": {"ratio_epsilon": 1e-9, "log_transform": [], "drop_zero_variance": False}}
    out, _ = build_flow_features(_frame(), cfg)
    # 第 2 行持续时间为 0，第 2、3 行没有反向包
    assert pd.isna(out["packet_ratio"].iloc[1])
    assert pd.isna(out["byte_rate"].iloc[1])
    assert pd.isna(out["syn_ack_ratio"].iloc[1])
    for col in ("packet_ratio", "byte_ratio", "syn_ack_ratio", "iat_cv"):
        arr = out[col].to_numpy(dtype="float64", na_value=np.nan)
        assert not np.isinf(arr).any()


def test_source_column_takes_precedence():
    df = _frame()
    df["total_packets"] = [999.0, 888.0, 777.0]  # 源数据已提供
    out, report = build_flow_features(df)
    assert out["total_packets"].tolist() == [999.0, 888.0, 777.0]
    status = next(f for f in report.features if f.name == "total_packets")
    assert status.status == "source"


def test_equivalent_column_is_not_duplicated():
    df = _frame()
    df["flow_packets_s"] = [1.0, 2.0, 3.0]
    out, report = build_flow_features(df)
    assert "packet_rate" not in out.columns  # 不重复创建
    status = next(f for f in report.features if f.name == "packet_rate")
    assert status.status == "equivalent"
    assert "flow_packets_s" in status.note


def test_unavailable_when_inputs_missing():
    df = _frame().drop(columns=["active_mean", "idle_mean"])
    out, report = build_flow_features(df)
    assert "active_inactive_ratio" not in out.columns
    status = next(f for f in report.features if f.name == "active_inactive_ratio")
    assert status.status == "unavailable"
    assert "active_mean" in status.note


def test_log_transform_creates_suffixed_columns():
    df = _frame()
    out, _ = build_flow_features(df)
    assert "flow_duration_log" in out.columns
    assert out["flow_duration_log"].iloc[0] == pytest.approx(np.log1p(1_000_000.0))
    # 原列保持不变
    assert out["flow_duration"].iloc[0] == 1_000_000.0


def test_zero_variance_features_are_dropped():
    df = _frame()
    df["syn_flag_count"] = [0.0, 0.0, 0.0]  # 全零，syn_ack_ratio 无信息量
    out, report = build_flow_features(df)
    assert "syn_ack_ratio" not in out.columns
    assert "syn_ack_ratio" in report.dropped_zero_variance


def test_extreme_values_are_clipped_and_counted():
    df = _frame()
    df.loc[0, "total_length_of_fwd_packets"] = 1e13
    builder = FlowFeatureBuilder(
        {"flow": {"clip_abs_value": 1e12, "ratio_epsilon": 1e-9, "log_transform": []}}
    )
    out, report = builder.build(df)
    assert out["total_bytes"].max() <= 1e12 * 2
    assert report.clipped.get("total_bytes", 0) >= 1


def test_empty_frame_is_safe():
    out, report = build_flow_features(pd.DataFrame())
    assert out.empty
    assert report.rows == 0
