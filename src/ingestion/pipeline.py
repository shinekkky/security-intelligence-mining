"""数据接入主流程：原始数据 -> ODS -> 数据质量 -> DWD。

                       ┌──────────────┐
   原始 CSV ──分块读取──▶│ ODS 原始层    │ 原始列 + 来源/行号/事件ID
                       └──────┬───────┘
                              │ 字段映射
                       ┌──────▼───────┐
                       │ 标准化 + 标签 │
                       └──────┬───────┘
                              │ 12 条规则
                    ┌─────────┴─────────┐
                    ▼                   ▼
              DWD 标准明细         invalid_records 隔离区
                    │
                    │ 全局指纹去重
                    ▼
            security_events.parquet
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq

from src.common.config import data_sources_config, data_root, get_source, path_for
from src.common.utils import get_logger, stable_event_id
from src.ingestion.loader import DataFile, DataLoader, find_duplicate_files
from src.ingestion.validator import (
    DataQualityValidator,
    QualityReport,
    ValidationContext,
    merge_quality_reports,
)
from src.preprocessing.label_mapper import LabelCoverage, LabelMapper
from src.preprocessing.normalizer import NormalizationReport, Normalizer
from src.storage import repositories as repo
from src.storage.duckdb_client import DuckDBClient

logger = get_logger(__name__)

DEDUPE_AND_EXPORT_SQL = """
CREATE OR REPLACE TEMP TABLE _dwd AS
SELECT * EXCLUDE (_rn) FROM (
    SELECT *, row_number() OVER (
        PARTITION BY record_fingerprint
        ORDER BY ingestion_time, source_file, source_row_no
    ) AS _rn
    FROM read_parquet('{staging}', union_by_name = true)
) WHERE _rn = 1;
COPY _dwd TO '{target}' (FORMAT PARQUET, COMPRESSION ZSTD);
"""


@dataclass
class FileOutcome:
    file: DataFile
    status: str = "INGESTED"  # INGESTED / SKIPPED / DUPLICATE_FILE / FAILED
    rows_read: int = 0
    rows_valid: int = 0
    rows_quarantined: int = 0
    message: str = ""
    schema_variant: str = "unknown"


@dataclass
class PipelineResult:
    run_id: str
    source_id: str
    input_path: str
    outcomes: list[FileOutcome] = field(default_factory=list)
    quality_reports: list[QualityReport] = field(default_factory=list)
    normalization_reports: list[NormalizationReport] = field(default_factory=list)
    label_coverage: LabelCoverage = field(default_factory=LabelCoverage)
    rows_read: int = 0
    rows_valid: int = 0
    rows_quarantined: int = 0
    rows_in_dwd: int = 0
    rows_duplicate: int = 0
    dwd_path: str = ""
    status: str = "SUCCESS"

    def summary(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "source_id": self.source_id,
            "status": self.status,
            "files": len(self.outcomes),
            "rows_read": self.rows_read,
            "rows_valid": self.rows_valid,
            "rows_quarantined": self.rows_quarantined,
            "rows_duplicate": self.rows_duplicate,
            "rows_in_dwd": self.rows_in_dwd,
            "label_coverage": round(self.label_coverage.coverage_rate, 4),
            "dwd_path": self.dwd_path,
        }


def write_parquet_part(df: pd.DataFrame, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    table = pa.Table.from_pandas(df, preserve_index=False)
    pq.write_table(table, path, compression="snappy")


class IngestionPipeline:
    def __init__(
        self,
        source_id: str,
        input_path: str | Path,
        db_path: str | Path | None = None,
        force: bool = False,
        chunk_size: int | None = None,
        write_ods: bool = True,
    ) -> None:
        self.source_id = source_id
        self.input_path = Path(input_path)
        self.force = force
        self.write_ods = write_ods
        self.cfg = get_source(source_id)
        if chunk_size:
            self.cfg["chunk_size"] = chunk_size
        self.loader = DataLoader(source_id, self.cfg)
        self.mapper = LabelMapper()
        self.normalizer = Normalizer(dayfirst=bool(self.cfg.get("dayfirst", False)))
        self.validator = DataQualityValidator()
        self.client = DuckDBClient(db_path)
        self.known_sources = set(data_sources_config().get("sources", {}))

    # ------------------------------------------------------------------
    def run(self) -> PipelineResult:
        self.client.create_schema()
        result = PipelineResult(
            run_id=repo.start_run(self.client, self.source_id, str(self.input_path)),
            source_id=self.source_id,
            input_path=str(self.input_path),
        )

        files = self.loader.fingerprint_files(self.loader.discover(self.input_path))
        self._report_duplicate_files(files)
        already = repo.ingested_hashes(self.client, self.source_id)

        processed_hashes: set[str] = set()
        for data_file in files:
            if data_file.sha256 in processed_hashes:
                outcome = FileOutcome(
                    data_file, status="DUPLICATE_FILE",
                    message="与本次批次中前面的文件内容完全相同（SHA256 一致）",
                )
            elif data_file.sha256 in already and not self.force:
                outcome = FileOutcome(
                    data_file, status="SKIPPED", message="该文件已接入过（SHA256 命中登记表）"
                )
            else:
                outcome = self._process_file(data_file, result)
                processed_hashes.add(data_file.sha256)
            result.outcomes.append(outcome)
            self._record_file(outcome)

        self._finalize(result)
        repo.finish_run(
            self.client,
            result.run_id,
            files_seen=len(result.outcomes),
            files_ingested=sum(o.status == "INGESTED" for o in result.outcomes),
            files_skipped=sum(o.status in {"SKIPPED", "DUPLICATE_FILE"} for o in result.outcomes),
            files_failed=sum(o.status == "FAILED" for o in result.outcomes),
            rows_read=result.rows_read,
            rows_valid=result.rows_valid,
            rows_quarantined=result.rows_quarantined,
            rows_duplicate=result.rows_duplicate,
            status=result.status,
        )
        return result

    # ------------------------------------------------------------------
    def _process_file(self, data_file: DataFile, result: PipelineResult) -> FileOutcome:
        desc = self.loader.describe(data_file)
        outcome = FileOutcome(data_file, schema_variant=desc["schema_variant"])
        logger.info(
            "处理 %s ｜ 版本: %s ｜ 列数: %d ｜ 含IP: %s ｜ 含时间: %s",
            data_file.file_name,
            desc["schema_variant"],
            desc["column_count"],
            desc["has_ip_fields"],
            desc["has_timestamp"],
        )

        ods_dir = path_for("processed", "ods", self.source_id, data_file.sha256[:12])
        staging_dir = path_for(
            "processed", "dwd", "_staging", self.source_id, data_file.sha256[:12]
        )
        invalid_dir = path_for("interim", "invalid", self.source_id, data_file.sha256[:12])

        if staging_dir.exists() and any(staging_dir.glob("*.parquet")) and not self.force:
            outcome.status = "SKIPPED"
            outcome.message = "已存在标准化产物，未重复处理（--force 可强制重跑）"
            return outcome

        ingestion_time = pd.Timestamp.now()
        start_row = 1
        chunk_reports: list[QualityReport] = []
        try:
            for idx, chunk in enumerate(self.loader.read_chunks(data_file)):
                if chunk.empty:
                    continue
                self._write_ods(chunk, ods_dir, data_file, start_row, ingestion_time, idx)

                norm, norm_report = self.normalizer.normalize(
                    chunk,
                    source_id=self.source_id,
                    source_file=data_file.file_name,
                    start_row_no=start_row,
                    ingestion_time=ingestion_time,
                )
                result.normalization_reports.append(norm_report)

                ctx = ValidationContext(
                    available_fields={f for f, a in norm_report.fields.items() if a.available},
                    known_sources=self.known_sources,
                    metric_columns=norm_report.metric_columns,
                )
                validated = self.validator.validate(norm, ctx)
                chunk_reports.append(validated.report)

                keep = ~validated.quarantine_mask
                valid = norm.loc[keep].copy()
                valid["dq_flags"] = validated.flag_series[keep]
                write_parquet_part(valid, staging_dir / f"part-{idx:05d}.parquet")

                quarantined = norm.loc[~keep].copy()
                if not quarantined.empty:
                    quarantined["dq_flags"] = validated.flag_series[~keep]
                    write_parquet_part(quarantined, invalid_dir / f"part-{idx:05d}.parquet")

                outcome.rows_read += len(chunk)
                outcome.rows_valid += len(valid)
                outcome.rows_quarantined += len(quarantined)
                result.label_coverage = _merge_coverage(
                    result.label_coverage, self.mapper.coverage(valid)
                )
                start_row += len(chunk)

            data_file.row_count = outcome.rows_read
            outcome.status = "INGESTED"
        except Exception as exc:  # 单个文件失败不应中断整批
            logger.exception("文件处理失败: %s", data_file.file_name)
            outcome.status = "FAILED"
            outcome.message = f"{type(exc).__name__}: {exc}"

        if chunk_reports:
            merged = merge_quality_reports(chunk_reports)
            result.quality_reports.append(merged)
            repo.save_quality_report(self.client, merged)

        result.rows_read += outcome.rows_read
        result.rows_valid += outcome.rows_valid
        result.rows_quarantined += outcome.rows_quarantined
        return outcome

    # ------------------------------------------------------------------
    def _write_ods(
        self,
        chunk: pd.DataFrame,
        ods_dir: Path,
        data_file: DataFile,
        start_row: int,
        ingestion_time: pd.Timestamp,
        idx: int,
    ) -> None:
        """ODS 保留原始列，只追加来源追溯列。"""
        if not self.write_ods:
            return
        out = chunk.copy()
        row_nos = range(start_row, start_row + len(out))
        out.insert(0, "event_id", [stable_event_id(self.source_id, data_file.file_name, n) for n in row_nos])
        out.insert(1, "source_id", self.source_id)
        out.insert(2, "source_file", data_file.file_name)
        out.insert(3, "source_row_no", list(row_nos))
        out["ingestion_time"] = ingestion_time
        write_parquet_part(out, ods_dir / f"part-{idx:05d}.parquet")

    # ------------------------------------------------------------------
    def _finalize(self, result: PipelineResult) -> None:
        """按数据源构建 DWD。

        DWD 刻意按 source 隔离：真实数据和合成测试数据不能混在同一张表里，
        否则下游任何统计都会把测试流量算进去。
        跨源合并留给特征工程 / 实体画像环节显式选择——那时候你能明确知道自己在合并什么。
        """
        staging_root = data_root() / "processed" / "dwd" / "_staging" / self.source_id
        staging_glob = str(staging_root / "*" / "*.parquet")
        if not staging_root.exists() or not any(staging_root.rglob("*.parquet")):
            logger.warning("没有可用的标准化数据，跳过 DWD 构建")
            result.status = "EMPTY"
            return

        target = data_root() / "processed" / "dwd" / self.source_id / "security_events.parquet"
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists():
            target.unlink()
        self.client.execute(
            DEDUPE_AND_EXPORT_SQL.format(staging=staging_glob, target=str(target))
        )
        result.rows_in_dwd = int(self.client.scalar("SELECT COUNT(*) FROM _dwd"))
        staging_rows = int(
            self.client.scalar(
                f"SELECT COUNT(*) FROM read_parquet('{staging_glob}', union_by_name = true)"
            )
        )
        result.rows_duplicate = staging_rows - result.rows_in_dwd
        result.dwd_path = str(target)

        # 视图覆盖所有数据源，平台页面查"全部"时用；
        # 做具体分析时必须显式指定 source_id。
        ods_all = data_root() / "processed" / "ods"
        dwd_all = data_root() / "processed" / "dwd"
        self.client.refresh_views(
            ods_glob=str(ods_all / "*" / "*" / "*.parquet") if ods_all.exists() else None,
            dwd_glob=str(dwd_all / "*" / "security_events.parquet"),
        )
        repo.rebuild_label_dictionary(self.client)

        logger.info(
            "DWD 完成：%s 行（去重移除 %s 行）",
            f"{result.rows_in_dwd:,}", f"{result.rows_duplicate:,}",
        )

    # ------------------------------------------------------------------
    def _record_file(self, outcome: FileOutcome) -> None:
        f = outcome.file
        repo.record_ingest_file(
            self.client,
            {
                "sha256": f.sha256,
                "source_id": self.source_id,
                "file_name": f.file_name,
                "file_path": str(f.path),
                "size_bytes": f.size_bytes,
                "schema_variant": outcome.schema_variant,
                "row_count": outcome.rows_read,
                "status": outcome.status,
                "message": outcome.message,
                "ingested_at": datetime.now(),
            },
        )

    def _report_duplicate_files(self, files: list[DataFile]) -> None:
        for sha, paths in find_duplicate_files(files).items():
            logger.warning("发现内容重复的文件（%s）：%s", sha[:12], paths)

    def close(self) -> None:
        self.client.close()


def _merge_coverage(total: LabelCoverage, part: LabelCoverage) -> LabelCoverage:
    """把每个分块的标签覆盖率累加成文件级统计。"""
    total.total += part.total
    total.mapped += part.mapped
    total.unmapped += part.unmapped
    total.missing += part.missing
    for src, dst in (
        (part.by_attack_type, total.by_attack_type),
        (part.by_risk_label, total.by_risk_label),
        (part.unmapped_labels, total.unmapped_labels),
    ):
        for k, v in src.items():
            dst[k] = dst.get(k, 0) + v
    for raw, info in part.per_raw.items():
        if raw in total.per_raw:
            total.per_raw[raw]["event_count"] += info["event_count"]
        else:
            total.per_raw[raw] = dict(info)
    return total
