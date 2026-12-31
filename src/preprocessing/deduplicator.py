"""两级去重：文件级（SHA256）+ 记录级（内容指纹）。

为什么必须两级：
- 文件级：同一份 CSV 被重复下载、重复放进数据目录，是最常见的重复来源。
- 记录级：不同文件之间存在重叠时间段，或者同一批数据有多个导出副本。

记录级指纹包含 event_time 与流量统计量，因此
"同一五元组在不同时间出现多次"不会被误删——那可能是真实的多次通信。
"""

from __future__ import annotations

from dataclasses import dataclass

import pandas as pd

# 全局去重（跨文件）在 DuckDB 中执行。
# 用 QUALIFY + row_number 而不是 DISTINCT，是为了保留"被删掉了几条"之外的
# 首条记录完整信息（包括它来自哪个文件），便于追溯。
GLOBAL_DEDUPE_SQL = """
CREATE OR REPLACE TABLE security_events AS
SELECT * EXCLUDE (_rn) FROM (
    SELECT
        *,
        row_number() OVER (
            PARTITION BY record_fingerprint
            ORDER BY ingestion_time, source_file, source_row_no
        ) AS _rn
    FROM read_parquet('{glob}', union_by_name = true)
) WHERE _rn = 1;
"""


@dataclass
class DedupStats:
    rows_in: int = 0
    rows_out: int = 0
    removed: int = 0

    @property
    def rate(self) -> float:
        return self.removed / self.rows_in if self.rows_in else 0.0

    def to_dict(self) -> dict:
        return {
            "rows_in": self.rows_in,
            "rows_out": self.rows_out,
            "removed": self.removed,
            "duplicate_rate": round(self.rate, 6),
        }


def find_duplicate_mask(
    df: pd.DataFrame, fingerprint_col: str = "record_fingerprint"
) -> pd.Series:
    """标记帧内重复记录（保留首次出现）。

    注意：只在本帧内判重。跨文件/跨分块的重叠由 DuckDB 全局去重兜底，
    两层结果都会写进质量报告。
    """
    if fingerprint_col not in df.columns:
        return pd.Series(False, index=df.index)
    return df[fingerprint_col].duplicated(keep="first")


def deduplicate_frame(
    df: pd.DataFrame, fingerprint_col: str = "record_fingerprint"
) -> tuple[pd.DataFrame, DedupStats]:
    dup = find_duplicate_mask(df, fingerprint_col)
    stats = DedupStats(rows_in=len(df), rows_out=int((~dup).sum()), removed=int(dup.sum()))
    return df.loc[~dup], stats
