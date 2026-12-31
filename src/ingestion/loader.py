"""数据加载器。

职责边界：只负责"把文件安全地读进来"，不做清洗、不做标签映射。
- 目录扫描、格式识别、编码统一
- 文件 SHA256（用于文件级去重）
- 分块读取（大文件不进内存）
- 字段名规范化前的原始列清单

CIC-IDS2017 有两个常见发行版本，列结构差别很大：
    TrafficLabelling 版：含 Source IP / Destination IP / Timestamp，实体画像可用
    MachineLearningCSV 版：只有流级统计量，没有 IP 与时间
加载器会自动识别版本并记录下来，下游据此决定哪些分析能力可用。
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

import pandas as pd

from src.common.config import get_source, norm_key
from src.common.utils import calculate_file_hash, get_logger

logger = get_logger(__name__)

SUPPORTED_SUFFIXES = {".csv", ".tsv", ".txt"}

# 用于识别发行版本的标志列（已规范化）
_VERSION_PROBES = {
    "trafficlabelling": {"source_ip", "destination_ip", "timestamp"},
    "machinelearningcsv": {"flow_duration", "total_fwd_packets", "label"},
}


@dataclass
class DataFile:
    path: Path
    source_id: str
    file_name: str
    size_bytes: int
    sha256: str = ""
    row_count: int = 0

    def to_dict(self) -> dict:
        return {
            "source_id": self.source_id,
            "file_name": self.file_name,
            "file_path": str(self.path),
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
            "row_count": self.row_count,
        }


def detect_schema_variant(columns: list[str]) -> str:
    keys = {norm_key(c) for c in columns}
    best, best_score = "unknown", 0.0
    for variant, probes in _VERSION_PROBES.items():
        score = len(probes & keys) / len(probes)
        if score > best_score:
            best, best_score = variant, score
    return best if best_score >= 0.6 else "unknown"


class DataLoader:
    def __init__(self, source_id: str, config: dict | None = None) -> None:
        self.config = config or get_source(source_id)
        self.source_id = source_id
        self.encoding = self.config.get("encoding", "utf-8")
        self.chunk_size = int(self.config.get("chunk_size", 200_000))
        self.separator = self.config.get("csv_separator", ",")

    # ------------------------------------------------------------------
    # 发现
    # ------------------------------------------------------------------
    def discover(self, input_path: str | Path) -> list[DataFile]:
        """扫描单个文件或整个目录。"""
        path = Path(input_path)
        if path.is_file():
            candidates = [path]
        elif path.is_dir():
            candidates = sorted(
                p for p in path.rglob("*")
                if p.is_file() and p.suffix.lower() in SUPPORTED_SUFFIXES
            )
        else:
            raise FileNotFoundError(f"输入路径不存在: {path}")

        files = [
            DataFile(
                path=p,
                source_id=self.source_id,
                file_name=p.name,
                size_bytes=p.stat().st_size,
            )
            for p in candidates
        ]
        logger.info("扫描到 %d 个文件，共 %s", len(files), _total_size(files))
        return files

    def fingerprint_files(self, files: list[DataFile]) -> list[DataFile]:
        """计算每个文件的 SHA256（用于文件级去重）。"""
        for f in files:
            if not f.sha256:
                f.sha256 = calculate_file_hash(f.path)
        return files

    # ------------------------------------------------------------------
    # 读取
    # ------------------------------------------------------------------
    def _read_csv(self, path: Path, **kwargs) -> pd.DataFrame | Iterator[pd.DataFrame]:
        sep = "\t" if path.suffix.lower() == ".tsv" else self.separator
        base = dict(sep=sep, encoding=self.encoding, low_memory=False, **kwargs)
        try:
            return pd.read_csv(path, on_bad_lines="skip", **base)
        except TypeError:  # 老版本 pandas 没有 on_bad_lines
            return pd.read_csv(path, **base)

    def read_chunks(self, data_file: DataFile) -> Iterator[pd.DataFrame]:
        """分块迭代读取，块大小取自数据源配置。"""
        sep = "\t" if data_file.path.suffix.lower() == ".tsv" else self.separator
        logger.info(
            "读取 %s（%s，chunk=%d，encoding=%s）",
            data_file.file_name,
            _human(data_file.size_bytes),
            self.chunk_size,
            self.encoding,
        )
        reader = pd.read_csv(
            data_file.path,
            sep=sep,
            encoding=self.encoding,
            low_memory=False,
            chunksize=self.chunk_size,
            on_bad_lines="skip",
        )
        for chunk in reader:
            chunk.columns = [str(c).strip() for c in chunk.columns]
            yield chunk.reset_index(drop=True)

    def read_all(self, data_file: DataFile) -> pd.DataFrame:
        """小文件一次性读取（测试与探索用，不要对大文件调用）。"""
        df = self._read_csv(data_file.path)
        df.columns = [str(c).strip() for c in df.columns]
        data_file.row_count = len(df)
        return df

    def describe(self, data_file: DataFile) -> dict:
        """读取表头，返回文件画像（不读数据体）。"""
        sep = "\t" if data_file.path.suffix.lower() == ".tsv" else self.separator
        head = pd.read_csv(
            data_file.path, sep=sep, encoding=self.encoding, nrows=5, low_memory=False
        )
        columns = [str(c).strip() for c in head.columns]
        return {
            "file_name": data_file.file_name,
            "columns": columns,
            "column_count": len(columns),
            "schema_variant": detect_schema_variant(columns),
            "has_ip_fields": "source_ip" in {norm_key(c) for c in columns},
            "has_timestamp": "timestamp" in {norm_key(c) for c in columns},
        }


def find_duplicate_files(files: list[DataFile]) -> dict[str, list[str]]:
    """按 SHA256 分组，返回内容重复的文件组。"""
    groups: dict[str, list[str]] = {}
    for f in files:
        groups.setdefault(f.sha256, []).append(str(f.path))
    return {k: v for k, v in groups.items() if len(v) > 1}


def _total_size(files: list[DataFile]) -> str:
    return _human(sum(f.size_bytes for f in files))


def _human(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.1f}{unit}"
        n /= 1024
    return f"{n:.1f}TB"
