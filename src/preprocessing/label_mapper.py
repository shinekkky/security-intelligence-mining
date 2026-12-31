"""三级攻击标签体系映射。

设计要点（对应岗位"建立标准化的数据结构与标签体系"）：
- 原始标签 raw_label 原样保留，一个字都不改；
- 标准标签写进 standard_attack_type / risk_label；
- 模型预测与人工复核使用独立列 predicted_attack_type / confirmed_attack_type，
  任何后续环节都不允许覆盖 raw_label。

关于 CIC-IDS2017 的乱码：原始 CSV 用 Windows-1252 编码，
"Web Attack – Brute Force" 中的 en dash 在不同编码下会变成
"â€“"、"�" 或者丢掉。normalize_label() 直接剥掉非 ASCII 字符，
所以这些变体会被统一成同一个键 "web attack brute force"。
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any

import pandas as pd

from src.common.config import labels_config

_NON_ALNUM = re.compile(r"[^a-z0-9]+")


def normalize_label(value: Any) -> str:
    """把任意写法的原始标签压成稳定的匹配键。"""
    if value is None:
        return ""
    try:
        # 同时覆盖 float('nan')、pd.NA、pd.NaT、None
        if pd.isna(value):
            return ""
    except (TypeError, ValueError):
        pass
    text = str(value)
    if not text.strip():
        return ""
    text = text.replace("﻿", "").replace("​", "")  # BOM / 零宽空格
    text = _repair_mojibake(text)
    text = unicodedata.normalize("NFKD", text)
    text = text.encode("ascii", "ignore").decode("ascii")
    return _NON_ALNUM.sub(" ", text.lower()).strip()


def _repair_mojibake(text: str) -> str:
    """修复"UTF-8 字节被当成 cp1252 解码"产生的乱码。

    "–"（U+2013）的 UTF-8 编码是 E2 80 93，按 cp1252 解码会变成 "â€“"。
    这里反向还原一次；还原失败就原样返回，不会破坏正常文本。
    """
    for encoding in ("cp1252", "latin-1"):
        try:
            repaired = text.encode(encoding).decode("utf-8")
        except (UnicodeEncodeError, UnicodeDecodeError):
            continue
        return repaired
    return text


@dataclass
class LabelCoverage:
    """标签覆盖率统计，写入数据质量报告。"""

    total: int = 0
    mapped: int = 0
    unmapped: int = 0
    missing: int = 0
    unmapped_labels: dict[str, int] = field(default_factory=dict)
    by_attack_type: dict[str, int] = field(default_factory=dict)
    by_risk_label: dict[str, int] = field(default_factory=dict)
    # 原始标签 -> {attack, risk, status, count}，用于写 label_dictionary 表
    per_raw: dict[str, dict[str, Any]] = field(default_factory=dict)

    @property
    def coverage_rate(self) -> float:
        return self.mapped / self.total if self.total else 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "total": self.total,
            "mapped": self.mapped,
            "unmapped": self.unmapped,
            "missing": self.missing,
            "coverage_rate": round(self.coverage_rate, 6),
            "unmapped_labels": dict(
                sorted(self.unmapped_labels.items(), key=lambda kv: -kv[1])
            ),
            "by_attack_type": dict(
                sorted(self.by_attack_type.items(), key=lambda kv: -kv[1])
            ),
            "by_risk_label": dict(
                sorted(self.by_risk_label.items(), key=lambda kv: -kv[1])
            ),
        }


class LabelMapper:
    def __init__(self, config: dict[str, Any] | None = None) -> None:
        cfg = config or labels_config()
        self.risk_levels: dict[str, str] = cfg.get("risk_levels", {})
        self.attack_types: dict[str, str] = cfg.get("standard_attack_types", {})
        self.default_unmapped = cfg.get("default_unmapped", {})
        self.label_map: dict[str, dict[str, str]] = {
            normalize_label(k): v for k, v in cfg.get("label_map", {}).items()
        }

    def lookup(self, raw_label: Any) -> tuple[str, str, str]:
        """返回 (standard_attack_type, risk_label, label_status)。"""
        return self.lookup_key(normalize_label(raw_label))

    def lookup_key(self, key: str) -> tuple[str, str, str]:
        """按已规范化的标签键查询，返回 (attack_type, risk_label, status)。"""
        if not key:
            return (
                self.default_unmapped.get("attack_type", "UNKNOWN"),
                self.default_unmapped.get("risk_label", "UNKNOWN"),
                "MISSING",
            )
        entry = self.label_map.get(key)
        if entry is None:
            return (
                self.default_unmapped.get("attack_type", "UNKNOWN"),
                self.default_unmapped.get("risk_label", "UNKNOWN"),
                "UNMAPPED",
            )
        return entry["attack_type"], entry["risk_label"], "MAPPED"

    def map_frame(self, df: pd.DataFrame, label_col: str = "raw_label") -> pd.DataFrame:
        """在 DataFrame 上追加标准标签列（就地修改并返回）。

        对唯一值做映射而不是逐行 map，百万级数据也只处理几十个唯一标签。
        """
        if label_col in df.columns:
            raw = df[label_col].astype("string")
        else:
            raw = pd.Series(pd.NA, index=df.index, dtype="string")
        keys = raw.map(normalize_label).astype("string")
        table = {k: self.lookup_key(k) for k in keys.unique()}
        mapped = keys.map(table)
        df["standard_attack_type"] = [t[0] for t in mapped]
        df["risk_label"] = [t[1] for t in mapped]
        df["label_status"] = [t[2] for t in mapped]
        return df

    def coverage(self, df: pd.DataFrame) -> LabelCoverage:
        cov = LabelCoverage(total=len(df))
        if df.empty:
            return cov
        status = df["label_status"].value_counts()
        cov.mapped = int(status.get("MAPPED", 0))
        cov.unmapped = int(status.get("UNMAPPED", 0))
        cov.missing = int(status.get("MISSING", 0))
        cov.by_attack_type = {
            str(k): int(v) for k, v in df["standard_attack_type"].value_counts().items()
        }
        cov.by_risk_label = {
            str(k): int(v) for k, v in df["risk_label"].value_counts().items()
        }
        unmapped_mask = df["label_status"] == "UNMAPPED"
        if unmapped_mask.any():
            raw = df.loc[unmapped_mask, "raw_label"].astype("string").fillna("<NULL>")
            cov.unmapped_labels = {str(k): int(v) for k, v in raw.value_counts().items()}

        table = pd.DataFrame(
            {
                "raw": df["raw_label"].astype("string").fillna("<NULL>") if "raw_label" in df.columns
                else pd.Series("<NULL>", index=df.index, dtype="string"),
                "attack": df["standard_attack_type"],
                "risk": df["risk_label"],
                "status": df["label_status"],
            }
        )
        grouped = table.groupby("raw", dropna=False).agg(
            count=("attack", "size"),
            attack=("attack", "first"),
            risk=("risk", "first"),
            status=("status", "first"),
        )
        cov.per_raw = {
            str(idx): {
                "standard_attack_type": row["attack"],
                "risk_label": row["risk"],
                "label_status": row["status"],
                "event_count": int(row["count"]),
            }
            for idx, row in grouped.iterrows()
        }
        return cov
