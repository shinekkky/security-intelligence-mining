"""预处理层测试：字段映射、标签体系、指纹与去重。"""

from __future__ import annotations

import pandas as pd
import pytest

from src.common.config import norm_key
from src.preprocessing.cleaner import canonicalize_ip, map_protocol, parse_timestamp, to_float
from src.preprocessing.deduplicator import deduplicate_frame
from src.preprocessing.label_mapper import LabelMapper, normalize_label
from src.preprocessing.normalizer import Normalizer

CIC_ROW = {
    "Source IP": "192.168.10.5",
    "Source Port": "54321",
    "Destination IP": "10.0.0.7",
    "Destination Port": "80",
    "Protocol": "6",
    "Timestamp": "2017-07-03 09:00:00",
    "Flow Duration": "1000",
    "Total Fwd Packets": "10",
    "Total Backward Packets": "4",
    "Total Length of Fwd Packets": "500",
    "Total Length of Bwd Packets": "200",
    "Flow IAT Mean": "71.4",
    "Label": "BENIGN",
}


def make_frame(rows: int = 3, **overrides) -> pd.DataFrame:
    records = []
    for i in range(rows):
        row = dict(CIC_ROW)
        row["Source IP"] = f"192.168.10.{i + 1}"
        row["Timestamp"] = f"2017-07-03 09:00:{i:02d}"
        records.append(row)
    for key, value in overrides.items():
        for rec in records:
            rec[key] = value
    return pd.DataFrame(records)


# ---------------------------------------------------------------------------
def test_norm_key_handles_cic_column_names():
    assert norm_key("Total Fwd Packets") == "total_fwd_packets"
    assert norm_key("Flow Bytes/s") == "flow_bytes_s"
    assert norm_key(" Source IP ") == "source_ip"


@pytest.mark.parametrize(
    "raw",
    [
        "Web Attack – Brute Force",   # en dash
        "Web Attack â€“ Brute Force",  # latin-1 误解码
        "Web Attack \x96 Brute Force",  # cp1252 字节
        "web attack - brute force",
    ],
)
def test_label_normalization_collapses_encoding_variants(raw):
    assert normalize_label(raw) == "web attack brute force"


def test_label_mapper_covers_all_cic_labels():
    mapper = LabelMapper()
    expected = {
        "BENIGN": ("BENIGN", "BENIGN"),
        "DoS Hulk": ("DOS", "MALICIOUS"),
        "PortScan": ("PORT_SCAN", "MALICIOUS"),
        "FTP-Patator": ("BRUTE_FORCE", "MALICIOUS"),
        "Infilteration": ("INFILTRATION", "MALICIOUS"),
        "Web Attack – XSS": ("WEB_ATTACK", "MALICIOUS"),
        "Heartbleed": ("OTHER", "MALICIOUS"),
    }
    for raw, (attack, risk) in expected.items():
        assert mapper.lookup(raw) == (attack, risk, "MAPPED")


def test_label_mapper_marks_missing_and_unmapped():
    mapper = LabelMapper()
    assert mapper.lookup(None)[2] == "MISSING"
    assert mapper.lookup(pd.NA)[2] == "MISSING"
    assert mapper.lookup("Made Up Attack")[2] == "UNMAPPED"


def test_map_frame_does_not_touch_raw_label():
    mapper = LabelMapper()
    df = pd.DataFrame({"raw_label": ["BENIGN", "PortScan"]})
    out = mapper.map_frame(df).copy()
    assert out["raw_label"].tolist() == ["BENIGN", "PortScan"]
    assert out["standard_attack_type"].tolist() == ["BENIGN", "PORT_SCAN"]
    assert "predicted_attack_type" not in out.columns  # 由 normalizer 负责占位


# ---------------------------------------------------------------------------
def test_normalize_maps_fields_and_derives_counts():
    normalizer = Normalizer()
    out, report = normalizer.normalize(make_frame(), "synthetic_cicids2017", "t.csv")

    assert out["src_ip"].iloc[0] == "192.168.10.1"
    assert out["protocol"].iloc[0] == "TCP"
    assert out["dst_port"].iloc[0] == 80
    # packet_count / byte_count 由正反向字段推导
    assert out["packet_count"].iloc[0] == 14
    assert out["byte_count"].iloc[0] == 700
    assert report.fields["src_ip"].available is True
    assert out["predicted_attack_type"].isna().all()


def test_normalize_reports_unavailable_fields_without_faking_them():
    """MachineLearningCSV 版本没有 IP 和时间字段。"""
    df = make_frame().drop(columns=["Source IP", "Destination IP", "Timestamp"])
    out, report = Normalizer().normalize(df, "synthetic_cicids2017", "ml.csv")

    assert report.fields["src_ip"].available is False
    assert report.fields["event_time"].available is False
    assert out["src_ip"].isna().all()
    assert out["event_time"].isna().all()


def test_normalize_is_deterministic():
    a, _ = Normalizer().normalize(make_frame(), "synthetic_cicids2017", "t.csv")
    b, _ = Normalizer().normalize(make_frame(), "synthetic_cicids2017", "t.csv")
    assert a["event_id"].tolist() == b["event_id"].tolist()
    assert a["record_fingerprint"].tolist() == b["record_fingerprint"].tolist()


def test_fingerprint_differs_when_content_differs():
    n = Normalizer()
    frame = make_frame(rows=2)
    base, _ = n.normalize(frame, "s", "t.csv")
    frame2 = frame.copy()
    frame2.loc[0, "Flow Duration"] = "9999"
    changed, _ = n.normalize(frame2, "s", "t.csv")
    assert base["record_fingerprint"].iloc[0] != changed["record_fingerprint"].iloc[0]
    assert base["record_fingerprint"].iloc[1] == changed["record_fingerprint"].iloc[1]


# ---------------------------------------------------------------------------
def test_cleaner_converts_inf_and_invalid_timestamps():
    assert to_float(pd.Series(["1.5", "Infinity", "x"])).tolist()[0] == 1.5
    assert pd.isna(to_float(pd.Series(["Infinity"])).iloc[0])
    assert pd.isna(parse_timestamp(pd.Series(["not-a-date"])).iloc[0])
    assert parse_timestamp(pd.Series(["2017-07-03 09:00:00"])).iloc[0].year == 2017


def test_cleaner_protocol_and_ip():
    assert map_protocol(pd.Series(["6", "17", "1"]), {"6": "TCP", "17": "UDP", "1": "ICMP"}).tolist() == [
        "TCP", "UDP", "ICMP",
    ]
    assert canonicalize_ip(pd.Series([" ::ffff:10.0.0.1 "])).iloc[0] == "10.0.0.1"


def test_deduplicate_frame_keeps_first_occurrence():
    df = pd.DataFrame({"record_fingerprint": ["a", "b", "a"], "v": [1, 2, 3]})
    out, stats = deduplicate_frame(df)
    assert out["v"].tolist() == [1, 2]
    assert stats.removed == 1
    assert stats.rows_in == 3


def test_fingerprint_widens_when_identity_fields_missing():
    """没有 IP/时间时，窄指纹会把大量正常流量判为重复，必须退化为宽指纹。"""
    df = make_frame(rows=6).drop(columns=["Source IP", "Destination IP", "Timestamp"])
    # 让每条流量的持续时间不同：这是真实数据里区分流量的主要依据
    df["Flow Duration"] = [str(100 + i) for i in range(6)]

    normalizer = Normalizer()
    out, report = normalizer.normalize(df, "cicids2017_ml", "ml.csv")

    assert report.fingerprint_scope == "wide"
    assert "flow_duration" in report.fingerprint_columns
    assert out["record_fingerprint"].nunique() == 6

    # 对照：只用身份字段做窄指纹时，这 6 条不同的流量会被压成同一条
    narrow = normalizer.build_fingerprint(
        out, ["dst_port", "packet_count", "byte_count", "protocol"]
    )
    assert narrow.nunique() == 1


def test_fingerprint_stays_narrow_when_identity_available():
    out, report = Normalizer().normalize(make_frame(), "cicids2017", "t.csv")
    assert report.fingerprint_scope == "narrow"
    assert out["record_fingerprint"].str.len().eq(64).all()
