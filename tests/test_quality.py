"""数据质量规则测试。

每条规则都要验证两件事：
1. 该触发时确实触发；
2. 字段不可用时是 SKIPPED，而不是把所有记录判为错误。
"""

from __future__ import annotations

import pandas as pd
import pytest

from src.ingestion.validator import (
    DataQualityValidator,
    ValidationContext,
    merge_quality_reports,
    rule_ip_format,
    rule_port_range,
    rule_protocol_valid,
    rule_required_fields,
    rule_time_valid,
)
from src.preprocessing.normalizer import Normalizer


def _frame(**overrides) -> pd.DataFrame:
    base = {
        "event_id": ["e1", "e2", "e3"],
        "source_id": ["src"] * 3,
        "source_file": ["f.csv"] * 3,
        "source_row_no": [1, 2, 3],
        "event_time": pd.to_datetime(["2017-07-03 09:00:00"] * 3),
        "src_ip": ["10.0.0.1", "10.0.0.2", "10.0.0.3"],
        "dst_ip": ["10.0.1.1", "10.0.1.2", "10.0.1.3"],
        "protocol": ["TCP", "TCP", "TCP"],
        "dst_port": [80, 443, 8080],
        "flow_duration": [1.0, 2.0, 3.0],
        "packet_count": [10, 20, 30],
        "byte_count": [100.0, 200.0, 300.0],
        "label_status": ["MAPPED"] * 3,
        "record_fingerprint": ["a", "b", "c"],
    }
    base.update(overrides)
    return pd.DataFrame(base)


def _ctx(**kwargs) -> ValidationContext:
    defaults = dict(
        available_fields={"event_time", "src_ip", "dst_ip", "protocol", "dst_port",
                          "flow_duration", "packet_count", "byte_count"},
        known_sources={"src"},
        metric_columns=["flow_duration"],
    )
    defaults.update(kwargs)
    return ValidationContext(**defaults)


def test_ip_format_flags_only_invalid_addresses():
    df = _frame(src_ip=["10.0.0.1", "192.168.1.999", "::1"])
    mask = rule_ip_format(df, _ctx())
    assert mask.tolist() == [False, True, False]


def test_ip_rule_skipped_when_field_unavailable():
    df = _frame().drop(columns=["src_ip", "dst_ip"])
    assert rule_ip_format(df, _ctx(available_fields={"protocol"})) is None


def test_port_range():
    df = _frame(dst_port=[80, 70000, -1])
    assert rule_port_range(df, _ctx()).tolist() == [False, True, True]


def test_protocol_validation():
    df = _frame(protocol=["TCP", "UDP", "WEIRD"])
    assert rule_protocol_valid(df, _ctx()).tolist() == [False, False, True]


def test_time_validation_catches_nat_and_future():
    df = _frame(
        event_time=pd.to_datetime(["2017-07-03", None, "2099-01-01"])
    )
    assert rule_time_valid(df, _ctx()).tolist() == [False, True, True]


def test_required_fields_skipped_when_nothing_available():
    assert rule_required_fields(_frame(), _ctx(available_fields=set())) is None


# ---------------------------------------------------------------------------
def test_validator_quarantines_and_flags_separately():
    df = _frame(
        src_ip=["10.0.0.1", "bad-ip", "10.0.0.3"],
        dst_port=[80, 70000, 443],          # MEDIUM：只标记，不隔离
        label_status=["MAPPED", "MAPPED", "UNMAPPED"],  # MEDIUM：只标记
    )
    out = DataQualityValidator().validate(df, _ctx())

    assert out.quarantine_mask.tolist() == [False, True, False]
    assert out.flag_series.tolist()[0] == ""
    assert "DQ03" in out.flag_series.tolist()[1]
    assert "DQ10" in out.flag_series.tolist()[2]

    report = out.report
    assert report.rows_total == 3
    assert report.rows_quarantined == 1
    assert report.rows_valid == 2
    assert report.pass_rate == pytest.approx(2 / 3)

    dq02 = next(r for r in report.rule_results if r.rule_id == "DQ02")
    assert dq02.status == "FAIL"
    assert dq02.violation_count == 1
    assert dq02.sample_event_ids == ["e2"]


def test_rule_results_are_sorted_by_severity():
    out = DataQualityValidator().validate(_frame(), _ctx())
    severities = [r.severity for r in out.report.rule_results]
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    assert severities == sorted(severities, key=lambda s: order[s])


def test_duplicate_rule_uses_fingerprint():
    df = _frame(record_fingerprint=["a", "a", "b"])
    out = DataQualityValidator().validate(df, _ctx())
    assert out.quarantine_mask.tolist() == [False, True, False]


def test_source_integrity_flags_unknown_source():
    df = _frame(source_id=["nope", "src", "src"])
    out = DataQualityValidator().validate(df, _ctx())
    assert out.quarantine_mask.tolist()[0] is True or bool(out.quarantine_mask.tolist()[0])


def test_end_to_end_with_normalized_frame():
    """用真实列名的数据走一遍 normalizer + validator。"""
    raw = pd.DataFrame(
        {
            "Source IP": ["10.0.0.1", "bad-ip", "10.0.0.3"],
            "Destination IP": ["10.0.1.1", "10.0.1.2", "10.0.1.3"],
            "Destination Port": [80, 443, 8080],
            "Protocol": [6, 6, 6],
            "Timestamp": [
                "2017-07-03 09:00:00",
                "2017-07-03 09:00:01",
                "2017-07-03 09:00:02",
            ],
            "Flow Duration": [10, -5, 30],
            "Total Fwd Packets": [1, 2, 3],
            "Total Backward Packets": [1, 2, 3],
            "Total Length of Fwd Packets": [10, 20, 30],
            "Total Length of Bwd Packets": [10, 20, 30],
            "Label": ["BENIGN", "PortScan", "MadeUp"],
        }
    )
    norm, report = Normalizer().normalize(raw, "synthetic_cicids2017", "t.csv")
    ctx = ValidationContext(
        available_fields={f for f, a in report.fields.items() if a.available},
        known_sources={"synthetic_cicids2017"},
        metric_columns=report.metric_columns,
    )
    out = DataQualityValidator().validate(norm, ctx)

    assert out.quarantine_mask.tolist() == [False, True, False]  # 非法 IP + 负时长
    assert "DQ10" in out.flag_series.tolist()[2]  # 未映射标签只标记


def test_merge_quality_reports_sums_chunks():
    df = _frame()
    v = DataQualityValidator()
    r1 = v.validate(df, _ctx()).report
    r2 = v.validate(df, _ctx()).report
    merged = merge_quality_reports([r1, r2])
    assert merged.rows_total == 6
    by_id = {r.rule_id: r for r in merged.rule_results}
    assert set(by_id) == {r.rule_id for r in r1.rule_results}


def test_time_rule_skipped_when_event_time_unavailable():
    """标准化层会补空的 event_time 列，规则必须看可用性而不是列是否存在。"""
    df = _frame(event_time=pd.Series(pd.NaT, index=range(3), dtype="datetime64[ns]"))
    ctx = _ctx(available_fields={"src_ip", "dst_ip", "protocol"})
    assert rule_time_valid(df, ctx) is None
    out = DataQualityValidator().validate(df, ctx)
    assert out.quarantine_mask.sum() == 0
