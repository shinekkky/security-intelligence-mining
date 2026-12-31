"""原始记录 -> 标准安全流量结构（DWD 同构）。

核心原则：字段可用性如实记录。
不同数据源能提供的字段不同，缺字段就是缺字段，
不填空值、不编造、不强行对齐成"看起来一样"。
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any

import numpy as np
import pandas as pd

from src.common.config import norm_key, schema_config
from src.common.utils import stable_event_id
from src.preprocessing import cleaner
from src.preprocessing.label_mapper import LabelMapper

# 这些列由程序生成，不参与"源数据是否具备该字段"的判断
_GENERATED_ALWAYS = {
    "event_id",
    "source_id",
    "source_file",
    "source_row_no",
    "standard_attack_type",
    "risk_label",
    "label_status",
    "predicted_attack_type",
    "confirmed_attack_type",
    "record_fingerprint",
    "dq_flags",
    "ingestion_time",
}

# DWD 输出列顺序：先标准字段，再指标列
_CANONICAL_ORDER = [
    "event_id",
    "source_id",
    "source_file",
    "source_row_no",
    "event_time",
    "src_ip",
    "src_port",
    "dst_ip",
    "dst_port",
    "protocol",
    "flow_duration",
    "packet_count",
    "byte_count",
    "raw_label",
    "standard_attack_type",
    "risk_label",
    "label_status",
    "predicted_attack_type",
    "confirmed_attack_type",
    "record_fingerprint",
    "dq_flags",
    "ingestion_time",
]


@dataclass
class FieldAvailability:
    field: str
    available: bool
    source_column: str | None = None
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "field": self.field,
            "available": self.available,
            "source_column": self.source_column,
            "reason": self.reason,
        }


@dataclass
class NormalizationReport:
    source_id: str = ""
    source_file: str = ""
    rows: int = 0
    fields: dict[str, FieldAvailability] = field(default_factory=dict)
    metric_columns: list[str] = field(default_factory=list)
    unmapped_source_columns: list[str] = field(default_factory=list)
    fingerprint_scope: str = "narrow"
    fingerprint_columns: list[str] = field(default_factory=list)

    @property
    def unavailable_fields(self) -> list[str]:
        return [f for f, a in self.fields.items() if not a.available]

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_id": self.source_id,
            "source_file": self.source_file,
            "rows": self.rows,
            "available_fields": [f for f, a in self.fields.items() if a.available],
            "unavailable_fields": self.unavailable_fields,
            "field_map": {f: a.to_dict() for f, a in self.fields.items()},
            "metric_columns": self.metric_columns,
            "unmapped_source_columns": self.unmapped_source_columns,
            "fingerprint_scope": self.fingerprint_scope,
            "fingerprint_columns": self.fingerprint_columns,
        }


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _empty_series(dtype: str, index: pd.Index) -> pd.Series:
    if dtype == "timestamp":
        return pd.Series(pd.NaT, index=index, dtype="datetime64[ns]")
    if dtype == "integer":
        return pd.Series(pd.NA, index=index, dtype="Int64")
    if dtype == "float":
        return pd.Series(np.nan, index=index, dtype="float64")
    return pd.Series(pd.NA, index=index, dtype="string")


class Normalizer:
    def __init__(
        self,
        schema: dict[str, Any] | None = None,
        mapper: LabelMapper | None = None,
        dayfirst: bool = False,
    ) -> None:
        schema = schema or schema_config()
        self.fields: dict[str, dict[str, Any]] = schema["canonical_fields"]
        self.protocol_map: dict[str, str] = schema.get("protocol_map", {})
        self.fingerprint_fields: list[str] = schema.get(
            "fingerprint_fields", ["event_time", "src_ip", "dst_ip", "protocol"]
        )
        metrics_cfg = schema.get("flow_metrics", {})
        self.keep_passthrough = bool(metrics_cfg.get("keep_numeric_passthrough", True))
        self.drop_columns = {
            norm_key(c) for c in metrics_cfg.get("drop_columns", [])
        }
        self.exclude_metric = {
            norm_key(c) for c in metrics_cfg.get("exclude_normalized", [])
        }
        self.mapper = mapper or LabelMapper()
        self.dayfirst = dayfirst

        # 别名索引：规范化列名 -> 标准字段
        self.alias_index: dict[str, str] = {}
        for name, spec in self.fields.items():
            self.alias_index.setdefault(norm_key(name), name)
            for alias in spec.get("aliases", []) or []:
                self.alias_index.setdefault(norm_key(alias), name)

    # ------------------------------------------------------------------
    # 列识别
    # ------------------------------------------------------------------
    def detect_columns(self, columns: list[str]) -> dict[str, str]:
        """返回 {标准字段: 源列名}。同一字段出现多个候选列时取第一个。"""
        found: dict[str, str] = {}
        for col in columns:
            canonical = self.alias_index.get(norm_key(col))
            if canonical and canonical not in found:
                found[canonical] = col
        return found

    # ------------------------------------------------------------------
    # 主流程
    # ------------------------------------------------------------------
    def normalize(
        self,
        raw_df: pd.DataFrame,
        source_id: str,
        source_file: str,
        start_row_no: int = 1,
        ingestion_time: pd.Timestamp | None = None,
    ) -> tuple[pd.DataFrame, NormalizationReport]:
        report = NormalizationReport(source_id=source_id, source_file=source_file)
        if raw_df.empty:
            return self._empty_frame(), report

        df = cleaner.strip_strings(raw_df)
        source_cols = list(df.columns)
        detected = self.detect_columns(source_cols)
        by_key: dict[str, str] = {}
        for col in source_cols:
            by_key.setdefault(norm_key(col), col)
        report.rows = len(df)

        out = pd.DataFrame(index=df.index)
        out["source_id"] = source_id
        out["source_file"] = source_file
        out["source_row_no"] = range(start_row_no, start_row_no + len(df))
        out["event_id"] = [
            stable_event_id(source_id, source_file, n) for n in out["source_row_no"]
        ]
        out["ingestion_time"] = pd.Series(
            ingestion_time or pd.Timestamp.now(), index=df.index, dtype="datetime64[ns]"
        )

        consumed = set(detected.values())
        used_metrics: list[str] = []

        # --- 标准字段 ---
        for name, spec in self.fields.items():
            if name in _GENERATED_ALWAYS or name in out.columns:
                continue
            col = detected.get(name)
            if col is not None:
                out[name] = self._cast(df[col], spec.get("type", "string"), name)
                report.fields[name] = FieldAvailability(
                    name, True, col, "源数据字段"
                )
                continue

            derived = spec.get("derived")
            derived_cols = [by_key.get(norm_key(d)) for d in derived] if derived else []
            if derived and all(derived_cols):
                parts = [self._cast(df[c], "float", c) for c in derived_cols]
                out[name] = pd.concat(parts, axis=1).sum(axis=1, min_count=1)
                if spec.get("type") == "integer":
                    out[name] = out[name].round().astype("Int64")
                report.fields[name] = FieldAvailability(
                    name,
                    True,
                    None,
                    "由 " + " + ".join(derived_cols) + " 推导",
                )
                continue

            report.fields[name] = FieldAvailability(
                name, False, None, self._missing_reason(name, spec, by_key)
            )

        # --- 数值指标透传（供特征工程使用） ---
        if self.keep_passthrough:
            for col in source_cols:
                key = norm_key(col)
                if col in consumed or key in self.drop_columns or key in self.exclude_metric:
                    continue
                if key in out.columns:
                    continue
                as_float = cleaner.to_float(df[col])
                if as_float.notna().mean() >= 0.5 and as_float.notna().any():
                    out[key] = as_float
                    used_metrics.append(key)
        report.metric_columns = used_metrics
        report.unmapped_source_columns = [
            c for c in source_cols if c not in consumed and norm_key(c) not in used_metrics
        ]

        # --- 预留列：模型预测 / 人工确认，永不覆盖原始标签 ---
        # 源数据缺失的标准字段也在这里补成空列：
        # 这不是"编造数据"，而是保持 DWD 表结构稳定，值为 NULL 就是 NULL。
        out["predicted_attack_type"] = pd.NA
        out["confirmed_attack_type"] = pd.NA
        out["dq_flags"] = pd.NA
        for name in _CANONICAL_ORDER:
            if name in out.columns:
                continue
            dtype = self.fields.get(name, {}).get("type", "string")
            out[name] = _empty_series(dtype, out.index)

        # --- 标签映射 ---
        self.mapper.map_frame(out)

        # --- 去重指纹 ---
        fp_columns, fp_scope = self.resolve_fingerprint_columns(report, out)
        out["record_fingerprint"] = self.build_fingerprint(
            out, fp_columns, wide=(fp_scope == "wide")
        )
        report.fingerprint_scope = fp_scope
        report.fingerprint_columns = fp_columns

        out = out[_CANONICAL_ORDER + [c for c in used_metrics if c not in _CANONICAL_ORDER]]
        return out.reset_index(drop=True), report

    # ------------------------------------------------------------------
    # 辅助
    # ------------------------------------------------------------------
    def _cast(self, series: pd.Series, dtype: str, field_name: str) -> pd.Series:
        if dtype == "timestamp":
            return cleaner.parse_timestamp(series, dayfirst=self.dayfirst)
        if dtype == "integer":
            return cleaner.to_nullable_int(series)
        if dtype == "float":
            return cleaner.to_float(series)
        if field_name in {"src_ip", "dst_ip"}:
            return cleaner.canonicalize_ip(series)
        if field_name == "protocol":
            return cleaner.map_protocol(series, self.protocol_map)
        return series.astype("string")

    def _missing_reason(
        self, name: str, spec: dict[str, Any], by_key: dict[str, str]
    ) -> str:
        if spec.get("derived"):
            missing = [d for d in spec["derived"] if norm_key(d) not in by_key]
            return "缺少推导所需字段: " + ", ".join(missing)
        if spec.get("aliases"):
            return "源数据中没有匹配到该字段的列"
        return "该字段由程序生成，源数据不提供"

    def resolve_fingerprint_columns(self, report: NormalizationReport, df: pd.DataFrame) -> tuple[list[str], str]:
        """确定指纹用哪些列。

        只有身份字段（时间、IP）可用时才能用"窄指纹"。
        如果数据集没有时间也没有 IP（例如 CIC-IDS2017 的 MachineLearningCSV 版本），
        只用端口和几个统计量做指纹会把大量正常流量误判为重复——
        实测在 Monday 文件上误删率高达 13%。
        这种情况下改用全部特征参与的"宽指纹"。
        """
        narrowed = [
            f
            for f in self.fingerprint_fields
            if f in df.columns and report.fields.get(f) is not None and report.fields[f].available
        ]
        has_time = "event_time" in narrowed
        has_ip = "src_ip" in narrowed or "dst_ip" in narrowed
        if has_time and has_ip:
            return narrowed, "narrow"

        metric_cols = [c for c in df.columns if c not in _CANONICAL_ORDER]
        wide = list(dict.fromkeys(narrowed + metric_cols + ["raw_label"]))
        return wide, "wide"

    def build_fingerprint(
        self,
        df: pd.DataFrame,
        columns: list[str] | None = None,
        wide: bool = False,
    ) -> pd.Series:
        """记录级指纹：内容相同的事件得到相同哈希。

        narrow：对身份字段拼串后取 SHA256，精确且开销低。
        wide：对全部特征列做 128 位哈希（两轮不同 hash_key），
              在缺少身份字段时仍能可靠区分记录。
        """
        if columns is None:
            columns = self.fingerprint_fields
        parts: list[pd.Series] = []
        for name in columns:
            if name not in df.columns:
                continue
            s = df[name]
            if pd.api.types.is_datetime64_any_dtype(s):
                text = s.dt.strftime("%Y-%m-%d %H:%M:%S").astype("string")
            elif pd.api.types.is_float_dtype(s):
                text = s.round(6).astype("string")
            elif pd.api.types.is_integer_dtype(s):
                text = s.astype("string")
            else:
                text = s.astype("string")
            parts.append(text.fillna("~"))
        if not parts:
            return pd.Series(pd.NA, index=df.index, dtype="string")

        if wide:
            sub = df[columns]
            # hash_key 必须是 16 字节，两轮不同密钥拼成 128 位指纹
            h1 = pd.util.hash_pandas_object(sub, index=False, hash_key="secintel-a-key01")
            h2 = pd.util.hash_pandas_object(sub, index=False, hash_key="secintel-b-key02")
            values = [
                f"{int(a):016x}{int(b):016x}"
                for a, b in zip(h1.to_numpy(), h2.to_numpy())
            ]
            return pd.Series(values, index=df.index, dtype="string")

        combined = parts[0]
        for p in parts[1:]:
            combined = combined.str.cat(p, sep="|")
        return combined.map(_sha).astype("string")

    def _empty_frame(self) -> pd.DataFrame:
        return pd.DataFrame(columns=_CANONICAL_ORDER)
