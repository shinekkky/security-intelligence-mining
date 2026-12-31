"""数据访问层：把所有 SQL 收在一处，业务代码不直接拼 SQL。

这样做的好处是后面加 FastAPI 时，路由层只需要调这些函数。
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

import pandas as pd

from src.ingestion.validator import QualityReport
from src.storage.duckdb_client import DuckDBClient


# ---------------------------------------------------------------------------
# ingest_files
# ---------------------------------------------------------------------------
def get_ingest_file(client: DuckDBClient, sha256: str) -> dict[str, Any] | None:
    df = client.query("SELECT * FROM ingest_files WHERE sha256 = ?", [sha256])
    return None if df.empty else df.iloc[0].to_dict()


def ingested_hashes(client: DuckDBClient, source_id: str) -> set[str]:
    df = client.query(
        "SELECT sha256 FROM ingest_files WHERE source_id = ? AND status = 'INGESTED'",
        [source_id],
    )
    return set(df["sha256"].tolist())


def record_ingest_file(client: DuckDBClient, record: dict[str, Any]) -> None:
    client.execute("DELETE FROM ingest_files WHERE sha256 = ?", [record["sha256"]])
    df = pd.DataFrame([record])
    client.append("ingest_files", df)


# ---------------------------------------------------------------------------
# data_quality_results
# ---------------------------------------------------------------------------
def save_quality_report(client: DuckDBClient, report: QualityReport) -> None:
    rows = report.to_records()
    if not rows:
        return
    df = pd.DataFrame(rows)
    df["generated_at"] = pd.to_datetime(df["generated_at"])
    client.execute(
        "DELETE FROM data_quality_results WHERE source_file = ?", [report.source_file]
    )
    client.append("data_quality_results", df)


def quality_summary(client: DuckDBClient) -> pd.DataFrame:
    return client.query(
        """
        SELECT source_file, rule_id, rule_name, severity, status,
               violation_count, violation_rate, rows_total
        FROM data_quality_results
        ORDER BY source_file, rule_id
        """
    )


# ---------------------------------------------------------------------------
# label_dictionary
# ---------------------------------------------------------------------------
def rebuild_label_dictionary(client: DuckDBClient) -> None:
    """从 security_events 全量重建标签字典。

    读全局视图而不是单次运行的临时表：标签字典是跨数据源的资产，
    不应该被"最后一次接入的是哪个源"决定内容。
    全量重建而不是增量累加，是为了保证幂等。
    """
    if not client.table_exists("security_events"):
        return
    client.execute("DELETE FROM label_dictionary")
    client.execute(
        """
        INSERT INTO label_dictionary
        SELECT
            COALESCE(raw_label, '<NULL>') AS raw_label,
            standard_attack_type,
            risk_label,
            label_status,
            COUNT(*)                      AS event_count,
            now()                         AS updated_at
        FROM security_events
        GROUP BY 1, 2, 3, 4
        """
    )


# ---------------------------------------------------------------------------
# ingestion_runs
# ---------------------------------------------------------------------------
def start_run(client: DuckDBClient, source_id: str, input_path: str) -> str:
    run_id = f"RUN-{datetime.now():%Y%m%d%H%M%S}-{uuid.uuid4().hex[:6]}"
    client.execute(
        """
        INSERT INTO ingestion_runs (run_id, source_id, input_path, started_at, status)
        VALUES (?, ?, ?, ?, 'RUNNING')
        """,
        [run_id, source_id, input_path, datetime.now()],
    )
    return run_id


def finish_run(client: DuckDBClient, run_id: str, **fields: Any) -> None:
    allowed = {
        "files_seen", "files_ingested", "files_skipped", "files_failed",
        "rows_read", "rows_valid", "rows_quarantined", "rows_duplicate",
        "status", "notes",
    }
    updates = {k: v for k, v in fields.items() if k in allowed}
    assignments = ", ".join(f"{k} = ?" for k in updates)
    params = list(updates.values()) + [datetime.now(), run_id]
    client.execute(
        f"UPDATE ingestion_runs SET {assignments + ', ' if assignments else ''}"
        f"finished_at = ? WHERE run_id = ?",
        params,
    )


def latest_run(client: DuckDBClient) -> dict[str, Any] | None:
    df = client.query(
        "SELECT * FROM ingestion_runs ORDER BY started_at DESC LIMIT 1"
    )
    return None if df.empty else df.iloc[0].to_dict()


# ---------------------------------------------------------------------------
# 常用汇总（平台页面与报告直接调用）
# ---------------------------------------------------------------------------
def _source_filter(source_id: str | None) -> tuple[str, list[Any]]:
    """所有面向展示的统计都必须能按来源过滤。

    默认不过滤会把测试数据和真实数据混在一起算，
    任何"总量""均值""趋势"都会失真。
    """
    if source_id is None:
        return "", []
    return " WHERE source_id = ?", [source_id]


def dataset_overview(client: DuckDBClient, source_id: str | None = None) -> dict[str, Any]:
    if not client.table_exists("security_events"):
        return {"rows": 0}
    where, params = _source_filter(source_id)
    row = client.query(
        f"""
        SELECT
            COUNT(*)                                        AS rows,
            COUNT(DISTINCT source_id)                       AS sources,
            COUNT(DISTINCT standard_attack_type)            AS attack_types,
            SUM(CASE WHEN risk_label = 'MALICIOUS' THEN 1 ELSE 0 END) AS malicious_rows,
            SUM(CASE WHEN risk_label = 'SUSPICIOUS' THEN 1 ELSE 0 END) AS suspicious_rows,
            MIN(event_time)                                 AS first_event,
            MAX(event_time)                                 AS last_event
        FROM security_events{where}
        """,
        params,
    ).iloc[0]
    return {k: (None if pd.isna(v) else v) for k, v in row.to_dict().items()}


def attack_distribution(
    client: DuckDBClient, source_id: str | None = None
) -> pd.DataFrame:
    if not client.table_exists("security_events"):
        return pd.DataFrame(columns=["standard_attack_type", "events", "share"])
    where, params = _source_filter(source_id)
    return client.query(
        f"""
        SELECT standard_attack_type,
               COUNT(*) AS events,
               COUNT(*) * 1.0 / SUM(COUNT(*)) OVER () AS share
        FROM security_events{where}
        GROUP BY 1
        ORDER BY events DESC
        """,
        params,
    )
