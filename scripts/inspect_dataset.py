"""下载完数据后先跑这个：看看这个文件到底有哪些列、能支撑哪些分析。

用法：
    python scripts/inspect_dataset.py --input data/raw/cicids2017
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.common.config import schema_config  # noqa: E402
from src.common.utils import get_logger  # noqa: E402
from src.ingestion.loader import DataLoader  # noqa: E402
from src.preprocessing.normalizer import Normalizer  # noqa: E402

logger = get_logger("inspect")


def main() -> int:
    parser = argparse.ArgumentParser(description="检查数据文件的列结构与可用性")
    parser.add_argument("--input", required=True)
    parser.add_argument("--source", default="cicids2017")
    args = parser.parse_args()

    loader = DataLoader(args.source)
    normalizer = Normalizer()
    files = loader.fingerprint_files(loader.discover(args.input))

    print(f"\n共 {len(files)} 个文件\n")
    for f in files:
        desc = loader.describe(f)
        print("=" * 78)
        print(f"{f.file_name}")
        print(f"  大小        : {f.size_bytes / 1024 / 1024:.1f} MB")
        print(f"  SHA256      : {f.sha256[:16]}…")
        print(f"  列数        : {desc['column_count']}")
        print(f"  版本识别    : {desc['schema_variant']}")
        print(f"  含源/目标IP : {desc['has_ip_fields']}")
        print(f"  含时间戳    : {desc['has_timestamp']}")
        detected = normalizer.detect_columns(desc["columns"])
        missing = [
            name
            for name, spec in schema_config()["canonical_fields"].items()
            if not spec.get("generated") and name not in detected and not spec.get("derived")
        ]
        print(f"  可映射标准字段: {len(detected)} 个")
        if missing:
            print(f"  缺失标准字段  : {', '.join(missing)}")
        print(f"  前 12 列      : {', '.join(desc['columns'][:12])}")

    print("\n判断标准：")
    print("  含 IP 与时间戳 -> 实体画像、关联分析可用")
    print("  只含流级统计量 -> 只能做流量分类与异常检测，实体级模块降级")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
