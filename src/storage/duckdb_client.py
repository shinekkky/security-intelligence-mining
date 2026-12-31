"""DuckDB 客户端封装。

选择 DuckDB 的理由：列存 + 零部署 + 能直接读 Parquet，
百万级到亿级的安全日志分析不需要先搭一套大数据平台。
后续要迁移到 MySQL / ClickHouse 时，SQL 基本可以平移。
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Sequence

import duckdb
import pandas as pd

from src.common.config import duckdb_path
from src.common.utils import get_logger

logger = get_logger(__name__)

_SCHEMA_FILE = Path(__file__).with_name("schema.sql")


class DuckDBClient:
    def __init__(self, db_path: str | Path | None = None, read_only: bool = False) -> None:
        self.db_path = Path(db_path) if db_path else duckdb_path()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = duckdb.connect(str(self.db_path), read_only=read_only)
        logger.info("DuckDB 已连接: %s", self.db_path)

    # ------------------------------------------------------------------
    def execute(self, sql: str, params: Sequence[Any] | None = None) -> duckdb.DuckDBPyConnection:
        return self.conn.execute(sql, list(params) if params else [])

    def query(self, sql: str, params: Sequence[Any] | None = None) -> pd.DataFrame:
        return self.conn.execute(sql, list(params) if params else []).df()

    def scalar(self, sql: str, params: Sequence[Any] | None = None) -> Any:
        row = self.conn.execute(sql, list(params) if params else []).fetchone()
        return row[0] if row else None

    def register(self, name: str, df: pd.DataFrame) -> None:
        """把 DataFrame 注册成临时视图，供 SQL 直接 join。"""
        self.conn.register(name, df)

    def append(self, table: str, df: pd.DataFrame) -> int:
        if df.empty:
            return 0
        self.register("_append_src", df)
        self.conn.execute(f"INSERT INTO {table} SELECT * FROM _append_src")
        self.conn.unregister("_append_src")
        return len(df)

    # ------------------------------------------------------------------
    def create_schema(self) -> None:
        sql = _SCHEMA_FILE.read_text(encoding="utf-8")
        self.conn.execute(sql)
        logger.info("表结构已就绪（%s）", self.db_path.name)

    def refresh_views(self, ods_glob: str | None = None, dwd_glob: str | None = None) -> None:
        """把 Parquet 文件挂成视图，ODS 永远可以回到原始记录。"""
        if ods_glob:
            self.conn.execute(f"""
                CREATE OR REPLACE VIEW raw_events AS
                SELECT * FROM read_parquet('{_escape(ods_glob)}', union_by_name = true)
            """)
        if dwd_glob:
            # security_events 是全局视图：覆盖所有数据源的 DWD。
            # 做具体分析时必须显式 WHERE source_id = ?，避免把测试数据算进去。
            self.conn.execute(f"""
                CREATE OR REPLACE VIEW security_events AS
                SELECT * FROM read_parquet('{_escape(dwd_glob)}', union_by_name = true)
            """)

    def table_exists(self, name: str) -> bool:
        """表或视图是否存在。security_events 是对 Parquet 的视图，所以要一并判断。"""
        return bool(
            self.scalar(
                """
                SELECT COUNT(*) FROM information_schema.tables
                WHERE table_name = ? AND table_schema NOT IN ('pg_catalog', 'information_schema')
                """,
                [name],
            )
        ) or bool(
            self.scalar(
                "SELECT COUNT(*) FROM information_schema.views WHERE table_name = ?", [name]
            )
        )

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> "DuckDBClient":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()


def _escape(path: str) -> str:
    return str(path).replace("'", "''")
