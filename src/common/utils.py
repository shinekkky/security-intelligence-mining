"""通用工具：日志、确定性 ID、文件哈希。"""

from __future__ import annotations

import hashlib
import logging
import sys
import uuid
from pathlib import Path

# 确定性 ID 的命名空间：固定值，保证同一输入永远得到同一 ID。
# 改动它会让所有历史 event_id 失效，非必要不要动。
EVENT_NAMESPACE = uuid.UUID("6f1a1b7e-3c1d-5a2e-9a41-0d2d9f5c0e11")

# Windows 控制台默认 GBK，中文日志会变成乱码
for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except (ValueError, OSError):
            pass


def get_logger(name: str = "secintel", level: int = logging.INFO) -> logging.Logger:
    logger = logging.getLogger(name)
    if not logger.handlers:
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(
            logging.Formatter("%(asctime)s | %(levelname)-7s | %(name)s | %(message)s")
        )
        logger.addHandler(handler)
        logger.setLevel(level)
    return logger


def stable_event_id(source_id: str, source_file: str, row_no: int) -> str:
    """由（来源、文件、行号）确定性生成事件 ID。

    这样重跑同一份数据得到的事件 ID 不变，告警和证据链才可复现。
    """
    return str(uuid.uuid5(EVENT_NAMESPACE, f"{source_id}|{source_file}|{row_no}"))


def calculate_file_hash(file_path: str | Path, chunk_size: int = 1024 * 1024) -> str:
    """分块计算文件 SHA256，避免大文件一次性读入内存。"""
    sha = hashlib.sha256()
    with open(file_path, "rb") as fh:
        for chunk in iter(lambda: fh.read(chunk_size), b""):
            sha.update(chunk)
    return sha.hexdigest()


def human_bytes(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024.0:
            return f"{n:.1f}{unit}"
        n /= 1024.0
    return f"{n:.1f}PB"
