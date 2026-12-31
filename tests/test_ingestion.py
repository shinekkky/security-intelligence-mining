"""接入层端到端测试：加载器、文件级去重、幂等重跑。"""

from __future__ import annotations

import pandas as pd
import pytest

from src.ingestion.loader import DataLoader, detect_schema_variant, find_duplicate_files
from src.ingestion.pipeline import IngestionPipeline

COLUMNS = [
    "Source IP", "Source Port", "Destination IP", "Destination Port", "Protocol",
    "Timestamp", "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
    "Total Length of Fwd Packets", "Total Length of Bwd Packets", "Label",
]


def write_csv(path, n=20, label="BENIGN", start_ip=1):
    rows = []
    for i in range(n):
        rows.append(
            {
                "Source IP": f"192.168.10.{start_ip + i}",
                "Source Port": 50000 + i,
                "Destination IP": "10.0.0.1",
                "Destination Port": 80,
                "Protocol": 6,
                "Timestamp": f"2017-07-03 09:00:{i % 60:02d}",
                "Flow Duration": 1000 + i,
                "Total Fwd Packets": 5,
                "Total Backward Packets": 3,
                "Total Length of Fwd Packets": 500,
                "Total Length of Bwd Packets": 300,
                "Label": label,
            }
        )
    pd.DataFrame(rows)[COLUMNS].to_csv(path, index=False)
    return path


@pytest.fixture()
def isolated_data_dir(tmp_path, monkeypatch):
    """把 data/ 指到临时目录，避免测试污染真实数据。"""
    data_dir = tmp_path / "data"
    monkeypatch.setenv("SECINTEL_DATA_DIR", str(data_dir))
    return data_dir


# ---------------------------------------------------------------------------
def test_detect_schema_variant():
    assert detect_schema_variant(COLUMNS) == "trafficlabelling"
    ml_only = ["Flow Duration", "Total Fwd Packets", "Label"]
    assert detect_schema_variant(ml_only) == "machinelearningcsv"
    assert detect_schema_variant(["a", "b"]) == "unknown"


def test_loader_discovers_and_chunks(tmp_path):
    write_csv(tmp_path / "a.csv", n=10)
    loader = DataLoader("synthetic_cicids2017", {"encoding": "utf-8", "chunk_size": 4})
    files = loader.discover(tmp_path)
    assert len(files) == 1

    chunks = list(loader.read_chunks(files[0]))
    assert [len(c) for c in chunks] == [4, 4, 2]
    assert "Source IP" in chunks[0].columns


def test_find_duplicate_files_by_hash(tmp_path):
    a = write_csv(tmp_path / "a.csv")
    b = tmp_path / "b.csv"
    b.write_bytes(a.read_bytes())
    loader = DataLoader("synthetic_cicids2017", {"encoding": "utf-8"})
    files = loader.fingerprint_files(loader.discover(tmp_path))
    dupes = find_duplicate_files(files)
    assert len(dupes) == 1
    assert len(next(iter(dupes.values()))) == 2


# ---------------------------------------------------------------------------
def test_pipeline_end_to_end(isolated_data_dir, tmp_path):
    raw = tmp_path / "raw"
    raw.mkdir()
    write_csv(raw / "monday.csv", n=30, label="BENIGN")
    write_csv(raw / "tuesday.csv", n=10, label="PortScan", start_ip=100)

    db = tmp_path / "test.duckdb"
    result = IngestionPipeline(
        "synthetic_cicids2017", raw, db_path=db, chunk_size=8
    ).run()

    assert result.status == "SUCCESS"
    assert result.rows_read == 40
    assert result.rows_in_dwd == 40
    assert result.label_coverage.by_attack_type["PORT_SCAN"] == 10
    assert (
        isolated_data_dir / "processed" / "dwd" / "synthetic_cicids2017" / "security_events.parquet"
    ).exists()
    assert (isolated_data_dir / "processed" / "ods").exists()


def test_pipeline_is_idempotent(isolated_data_dir, tmp_path):
    raw = tmp_path / "raw"
    raw.mkdir()
    write_csv(raw / "monday.csv", n=20)
    db = tmp_path / "test.duckdb"

    first = IngestionPipeline("synthetic_cicids2017", raw, db_path=db).run()
    second = IngestionPipeline("synthetic_cicids2017", raw, db_path=db).run()

    assert first.rows_in_dwd == 20
    # 第二次运行同一个文件：SKIPPED，不重复计入
    assert second.rows_read == 0
    assert second.outcomes[0].status == "SKIPPED"
    assert second.rows_in_dwd == 20


def test_pipeline_quarantines_bad_records(isolated_data_dir, tmp_path):
    raw = tmp_path / "raw"
    raw.mkdir()
    path = write_csv(raw / "monday.csv", n=10)
    df = pd.read_csv(path)
    df.loc[0, "Source IP"] = "1.2.3.999"      # DQ02 隔离
    df.loc[1, "Flow Duration"] = -1           # DQ06 隔离
    df.to_csv(path, index=False)

    result = IngestionPipeline(
        "synthetic_cicids2017", raw, db_path=tmp_path / "t.duckdb"
    ).run()

    assert result.rows_quarantined == 2
    assert result.rows_in_dwd == 8


def test_duplicate_file_recorded_not_reprocessed(isolated_data_dir, tmp_path):
    raw = tmp_path / "raw"
    raw.mkdir()
    a = write_csv(raw / "monday.csv", n=15)
    (raw / "monday_copy.csv").write_bytes(a.read_bytes())

    result = IngestionPipeline(
        "synthetic_cicids2017", raw, db_path=tmp_path / "t.duckdb"
    ).run()

    statuses = sorted(o.status for o in result.outcomes)
    assert statuses == ["DUPLICATE_FILE", "INGESTED"]
    assert result.rows_in_dwd == 15
