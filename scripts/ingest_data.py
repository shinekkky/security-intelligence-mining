"""数据接入入口：接入 -> 治理 -> 数据质量 -> DWD。

用法：
    python scripts/ingest_data.py --source cicids2017 --input data/raw/cicids2017
    python scripts/ingest_data.py --source synthetic_cicids2017 --input data/raw/synthetic
    python scripts/ingest_data.py --source cicids2017 --input ... --force   # 强制重跑
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.common.config import reports_root  # noqa: E402
from src.common.utils import get_logger  # noqa: E402
from src.evaluation.data_quality import write_report  # noqa: E402
from src.ingestion.pipeline import IngestionPipeline  # noqa: E402

logger = get_logger("ingest")


def main() -> int:
    parser = argparse.ArgumentParser(description="安全数据接入与治理")
    parser.add_argument("--source", required=True, help="data_sources.yaml 中登记的 source_id")
    parser.add_argument("--input", required=True, help="数据文件或目录")
    parser.add_argument("--db", default=None, help="DuckDB 路径，默认 data/security.duckdb")
    parser.add_argument("--chunk-size", type=int, default=None, help="分块大小（行）")
    parser.add_argument("--force", action="store_true", help="忽略已有的接入登记，强制重跑")
    parser.add_argument("--no-ods", action="store_true", help="不写 ODS 原始层（省磁盘）")
    parser.add_argument("--report-dir", default=None, help="质量报告输出目录")
    args = parser.parse_args()

    pipeline = IngestionPipeline(
        source_id=args.source,
        input_path=args.input,
        db_path=args.db,
        force=args.force,
        chunk_size=args.chunk_size,
        write_ods=not args.no_ods,
    )
    try:
        result = pipeline.run()
    finally:
        pipeline.close()

    summary = result.summary()
    print(json.dumps(summary, ensure_ascii=False, indent=2))

    if not result.quality_reports:
        # 所有文件都已接入过，本次没有产生新的检测结果。
        # 不要写出空报告覆盖之前那份有内容的。
        print("\n本次没有处理新文件（全部命中接入登记或内容重复）。")
        print("如需强制重跑，加 --force。")
        return 0 if result.status in {"SUCCESS", "EMPTY"} else 1

    out_dir = Path(args.report_dir) if args.report_dir else reports_root() / "data_quality" / args.source
    md_path, json_path = write_report(
        out_dir,
        reports=result.quality_reports,
        summary=summary,
        normalization=[r.to_dict() for r in result.normalization_reports],
        label_coverage=result.label_coverage.to_dict(),
    )
    print(f"\n质量报告: {md_path}")
    print(f"机器可读结果: {json_path}")
    return 0 if result.status in {"SUCCESS", "EMPTY"} else 1


if __name__ == "__main__":
    raise SystemExit(main())
