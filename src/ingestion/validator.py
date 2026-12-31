"""数据质量规则引擎（12 条规则）。

两个概念要分清：
- quarantine（隔离）：记录已不具备可信分析价值，进 invalid_records，不进入 DWD。
- flag（标记）：记录仍然可用，但已知存在质量问题，写进 dq_flags 供后续筛选。

规则是"可用性感知"的：源数据没有 src_ip 时，DQ02 状态为 SKIPPED 而不是
把所有记录判为非法——缺字段是数据源的客观限制，不是数据错误。
"""

from __future__ import annotations

import ipaddress
import time
from dataclasses import dataclass, field
from typing import Any, Callable

import numpy as np
import pandas as pd

from src.common.config import schema_config
from src.preprocessing.deduplicator import find_duplicate_mask

CheckResult = pd.Series | None
CheckFn = Callable[[pd.DataFrame, "ValidationContext"], CheckResult]

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


@dataclass
class ValidationContext:
    available_fields: set[str] = field(default_factory=set)
    known_sources: set[str] = field(default_factory=set)
    metric_columns: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class RuleSpec:
    rule_id: str
    rule_name: str
    description: str
    severity: str
    quarantine: bool
    check: CheckFn


@dataclass
class RuleResult:
    rule_id: str
    rule_name: str
    description: str
    severity: str
    status: str  # PASS / FAIL / SKIPPED
    violation_count: int = 0
    violation_rate: float = 0.0
    sample_event_ids: list[str] = field(default_factory=list)
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "description": self.description,
            "severity": self.severity,
            "status": self.status,
            "violation_count": self.violation_count,
            "violation_rate": round(self.violation_rate, 8),
            "sample_event_ids": self.sample_event_ids,
            "note": self.note,
        }


@dataclass
class QualityReport:
    source_id: str
    source_file: str
    rows_total: int
    rows_quarantined: int
    rows_flagged: int
    rule_results: list[RuleResult]
    numeric_quality: dict[str, dict[str, float]]
    elapsed_ms: float = 0.0
    generated_at: str = ""

    @property
    def rows_valid(self) -> int:
        return self.rows_total - self.rows_quarantined

    @property
    def pass_rate(self) -> float:
        return self.rows_valid / self.rows_total if self.rows_total else 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_id": self.source_id,
            "source_file": self.source_file,
            "rows_total": self.rows_total,
            "rows_valid": self.rows_valid,
            "rows_quarantined": self.rows_quarantined,
            "rows_flagged": self.rows_flagged,
            "pass_rate": round(self.pass_rate, 6),
            "elapsed_ms": round(self.elapsed_ms, 2),
            "generated_at": self.generated_at,
            "rules": [r.to_dict() for r in self.rule_results],
            "numeric_quality": self.numeric_quality,
        }

    def to_records(self) -> list[dict[str, Any]]:
        """展开成一行一规则，便于写入 data_quality_results 表。"""
        out = []
        for r in self.rule_results:
            out.append(
                {
                    "source_id": self.source_id,
                    "source_file": self.source_file,
                    "rows_total": self.rows_total,
                    "rows_quarantined": self.rows_quarantined,
                    "rows_valid": self.rows_valid,
                    **r.to_dict(),
                    "generated_at": self.generated_at,
                }
            )
        return out


@dataclass
class ValidationOutput:
    quarantine_mask: pd.Series
    flag_series: pd.Series
    report: QualityReport


# ---------------------------------------------------------------------------
# 规则实现：返回"违规"布尔掩码；返回 None 表示本条规则不适用（SKIPPED）
# ---------------------------------------------------------------------------


def _none(df: pd.DataFrame) -> pd.Series:
    return pd.Series(False, index=df.index)


def rule_required_fields(df: pd.DataFrame, ctx: ValidationContext) -> CheckResult:
    masks = [
        df[f].isna()
        for f in ("event_time", "src_ip", "dst_ip", "protocol")
        if f in ctx.available_fields and f in df.columns
    ]
    if not masks:
        return None
    mask = masks[0]
    for m in masks[1:]:
        mask = mask | m
    return mask


def rule_ip_format(df: pd.DataFrame, ctx: ValidationContext) -> CheckResult:
    masks = []
    for f in ("src_ip", "dst_ip"):
        if f not in ctx.available_fields or f not in df.columns:
            continue
        s = df[f]
        # 只对唯一值做解析，百万行数据实际只校验几千个 IP
        ok = set()
        for value in pd.unique(s.dropna()):
            try:
                ipaddress.ip_address(str(value))
                ok.add(value)
            except ValueError:
                continue
        masks.append(s.notna() & ~s.isin(ok))
    if not masks:
        return None
    mask = masks[0]
    for m in masks[1:]:
        mask = mask | m
    return mask


def rule_port_range(df: pd.DataFrame, ctx: ValidationContext) -> CheckResult:
    masks = []
    for f in ("src_port", "dst_port"):
        if f not in ctx.available_fields or f not in df.columns:
            continue
        s = pd.to_numeric(df[f], errors="coerce")
        masks.append(s.notna() & ((s < 0) | (s > 65535)))
    if not masks:
        return None
    mask = masks[0]
    for m in masks[1:]:
        mask = mask | m
    return mask


_KNOWN_PROTOCOLS = {"TCP", "UDP", "ICMP", "ICMPV6", "HOPOPT", "IPV6", "GRE", "ESP"}


def rule_protocol_valid(df: pd.DataFrame, ctx: ValidationContext) -> CheckResult:
    if "protocol" not in ctx.available_fields or "protocol" not in df.columns:
        return None
    s = df["protocol"]
    return s.notna() & ~s.isin(_KNOWN_PROTOCOLS)


def rule_time_valid(df: pd.DataFrame, ctx: ValidationContext) -> CheckResult:
    # 必须看"字段是否可用"而不是"列是否存在"：
    # 标准化层会为缺失字段补空列，只看列存在会把整表判为时间非法
    if "event_time" not in ctx.available_fields or "event_time" not in df.columns:
        return None
    s = df["event_time"]
    now = pd.Timestamp.now()
    return (
        s.isna()
        | (s < pd.Timestamp("1990-01-01"))
        | (s > now + pd.Timedelta(days=365))
    )


def _non_negative_rule(field_name: str) -> CheckFn:
    def _check(df: pd.DataFrame, ctx: ValidationContext) -> CheckResult:
        if field_name not in ctx.available_fields or field_name not in df.columns:
            return None
        s = pd.to_numeric(df[field_name], errors="coerce")
        return s.notna() & (s < 0)

    return _check


def rule_duplicate(df: pd.DataFrame, ctx: ValidationContext) -> CheckResult:
    if "record_fingerprint" not in df.columns:
        return None
    return find_duplicate_mask(df)


def rule_label_completeness(df: pd.DataFrame, ctx: ValidationContext) -> CheckResult:
    if "label_status" not in df.columns:
        return None
    return df["label_status"].fillna("MISSING").ne("MAPPED")


def rule_numeric_anomaly(df: pd.DataFrame, ctx: ValidationContext) -> CheckResult:
    cols = [c for c in ctx.metric_columns if c in df.columns]
    if not cols:
        return None
    mask = _none(df)
    for c in cols:
        arr = df[c].to_numpy(dtype="float64", na_value=np.nan)
        inf = np.isinf(arr)
        if inf.any():
            mask = mask | pd.Series(inf, index=df.index)
    return mask


def rule_source_integrity(df: pd.DataFrame, ctx: ValidationContext) -> CheckResult:
    mask = _none(df)
    if "source_id" in df.columns:
        sid = df["source_id"]
        bad = sid.isna() | sid.astype("string").str.strip().eq("")
        if ctx.known_sources:
            bad = bad | ~sid.isin(ctx.known_sources)
        mask = mask | bad
    if "source_file" in df.columns:
        sf = df["source_file"].astype("string")
        mask = mask | sf.isna() | sf.str.strip().eq("")
    if "source_row_no" in df.columns:
        rn = pd.to_numeric(df["source_row_no"], errors="coerce")
        mask = mask | rn.isna() | (rn <= 0)
    return mask


def default_rules() -> list[RuleSpec]:
    return [
        RuleSpec("DQ01", "REQUIRED_FIELDS_COMPLETE", "关键字段（时间/IP/协议）不得为空", "CRITICAL", True, rule_required_fields),
        RuleSpec("DQ02", "IP_FORMAT_VALIDATION", "IP 地址必须可解析（IPv4/IPv6）", "HIGH", True, rule_ip_format),
        RuleSpec("DQ03", "PORT_RANGE_VALIDATION", "端口必须在 0-65535 之间", "MEDIUM", False, rule_port_range),
        RuleSpec("DQ04", "PROTOCOL_VALUE_VALIDATION", "协议必须是已知协议", "MEDIUM", False, rule_protocol_valid),
        RuleSpec("DQ05", "TIMESTAMP_VALIDATION", "时间必须可解析且落在合理区间", "CRITICAL", True, rule_time_valid),
        RuleSpec("DQ06", "DURATION_VALIDATION", "流量持续时间不得为负", "HIGH", True, _non_negative_rule("flow_duration")),
        RuleSpec("DQ07", "PACKET_COUNT_VALIDATION", "数据包数量不得为负", "HIGH", True, _non_negative_rule("packet_count")),
        RuleSpec("DQ08", "BYTE_COUNT_VALIDATION", "字节数不得为负", "HIGH", True, _non_negative_rule("byte_count")),
        RuleSpec("DQ09", "DUPLICATE_RECORD", "同一批次内记录指纹重复", "MEDIUM", True, rule_duplicate),
        RuleSpec("DQ10", "LABEL_COMPLETENESS", "标记缺失或无法映射到标准标签", "MEDIUM", False, rule_label_completeness),
        RuleSpec("DQ11", "NUMERIC_VALUE_ANOMALY", "数值列不得出现 Inf", "LOW", False, rule_numeric_anomaly),
        RuleSpec("DQ12", "SOURCE_INTEGRITY", "来源标识、来源文件、行号必须完整", "CRITICAL", True, rule_source_integrity),
    ]


class DataQualityValidator:
    def __init__(self, rules: list[RuleSpec] | None = None) -> None:
        self.rules = rules if rules is not None else default_rules()

    def validate(self, df: pd.DataFrame, ctx: ValidationContext) -> ValidationOutput:
        started = time.perf_counter()
        quarantine = _none(df)
        flag_arrays: list[np.ndarray] = []
        results: list[RuleResult] = []

        for spec in self.rules:
            mask = spec.check(df, ctx)
            if mask is None:
                results.append(
                    RuleResult(
                        spec.rule_id, spec.rule_name, spec.description,
                        spec.severity, "SKIPPED",
                        note="源数据不具备该规则所需字段",
                    )
                )
                continue
            if len(mask) != len(df):
                raise ValueError(f"{spec.rule_id} 返回的掩码长度与数据行数不一致")
            violation = int(mask.sum())
            samples: list[str] = []
            if violation and "event_id" in df.columns:
                samples = (
                    df.loc[mask, "event_id"].astype("string").head(5).tolist()
                )
            results.append(
                RuleResult(
                    spec.rule_id, spec.rule_name, spec.description,
                    spec.severity,
                    "FAIL" if violation else "PASS",
                    violation_count=violation,
                    violation_rate=violation / len(df) if len(df) else 0.0,
                    sample_event_ids=samples,
                )
            )
            if spec.quarantine:
                quarantine = quarantine | mask
            else:
                flag_arrays.append(np.where(mask.to_numpy(), spec.rule_id, ""))

        flags = self._combine_flags(flag_arrays, df.index)
        rows_flagged = int((flags != "").sum())

        report = QualityReport(
            source_id=str(df["source_id"].iloc[0]) if "source_id" in df.columns and len(df) else "",
            source_file=str(df["source_file"].iloc[0]) if "source_file" in df.columns and len(df) else "",
            rows_total=len(df),
            rows_quarantined=int(quarantine.sum()),
            rows_flagged=rows_flagged,
            rule_results=sorted(
                results, key=lambda r: (SEVERITY_ORDER.get(r.severity, 9), r.rule_id)
            ),
            numeric_quality=self._numeric_quality(df, ctx),
            elapsed_ms=(time.perf_counter() - started) * 1000,
            generated_at=pd.Timestamp.now().isoformat(timespec="seconds"),
        )
        return ValidationOutput(quarantine_mask=quarantine, flag_series=flags, report=report)

    @staticmethod
    def _combine_flags(arrays: list[np.ndarray], index: pd.Index) -> pd.Series:
        if not arrays:
            return pd.Series("", index=index, dtype="string")
        stacked = np.vstack(arrays)
        joined = np.array(["|".join([x for x in col if x]) for col in stacked.T], dtype=object)
        return pd.Series(joined, index=index, dtype="string")

    @staticmethod
    def _numeric_quality(
        df: pd.DataFrame, ctx: ValidationContext
    ) -> dict[str, dict[str, float]]:
        out: dict[str, dict[str, float]] = {}
        for c in ctx.metric_columns:
            if c not in df.columns:
                continue
            arr = df[c].to_numpy(dtype="float64", na_value=np.nan)
            finite = arr[np.isfinite(arr)]
            out[c] = {
                "null_rate": float(np.isnan(arr).mean()) if len(arr) else 0.0,
                "inf_count": int(np.isinf(arr).sum()),
                "min": float(finite.min()) if finite.size else float("nan"),
                "max": float(finite.max()) if finite.size else float("nan"),
                "mean": float(finite.mean()) if finite.size else float("nan"),
            }
        return out


def merge_quality_reports(reports: list[QualityReport]) -> QualityReport:
    """把同一文件多个分块的检测结果合并成一条文件级结果。

    分块只是读取手段，数据质量结论应当以文件为单位。
    """
    if not reports:
        return QualityReport("", "", 0, 0, 0, [], {})
    if len(reports) == 1:
        return reports[0]

    by_rule: dict[str, RuleResult] = {}
    total_rows = sum(r.rows_total for r in reports)
    for rep in reports:
        for res in rep.rule_results:
            agg = by_rule.get(res.rule_id)
            if agg is None:
                by_rule[res.rule_id] = RuleResult(
                    res.rule_id, res.rule_name, res.description, res.severity,
                    res.status, res.violation_count, 0.0,
                    list(res.sample_event_ids), res.note,
                )
                continue
            agg.violation_count += res.violation_count
            if res.status == "FAIL":
                agg.status = "FAIL"
            if len(agg.sample_event_ids) < 5:
                agg.sample_event_ids.extend(
                    res.sample_event_ids[: 5 - len(agg.sample_event_ids)]
                )

    for res in by_rule.values():
        res.violation_rate = res.violation_count / total_rows if total_rows else 0.0
        if res.status == "SKIPPED":
            res.violation_rate = 0.0

    numeric: dict[str, dict[str, float]] = {}
    for rep in reports:
        numeric.update(rep.numeric_quality)

    return QualityReport(
        source_id=reports[0].source_id,
        source_file=reports[0].source_file,
        rows_total=total_rows,
        rows_quarantined=sum(r.rows_quarantined for r in reports),
        rows_flagged=sum(r.rows_flagged for r in reports),
        rule_results=sorted(
            by_rule.values(), key=lambda r: (SEVERITY_ORDER.get(r.severity, 9), r.rule_id)
        ),
        numeric_quality=numeric,
        elapsed_ms=sum(r.elapsed_ms for r in reports),
        generated_at=pd.Timestamp.now().isoformat(timespec="seconds"),
    )


def default_context(schema: dict[str, Any] | None = None, known_sources: set[str] | None = None) -> ValidationContext:
    schema = schema or schema_config()
    ctx = ValidationContext()
    ctx.known_sources = known_sources or set()
    ctx.available_fields = {
        name for name, spec in schema["canonical_fields"].items() if not spec.get("generated")
    }
    return ctx
