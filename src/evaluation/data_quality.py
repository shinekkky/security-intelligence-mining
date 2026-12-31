"""数据质量报告渲染（Markdown + JSON）。

报告的作用不是"证明数据很干净"，而是让审阅者能立刻看到：
哪些规则触发了、触发在哪、被隔离的记录去哪了、标签覆盖到哪一步。
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

import pandas as pd

from src.ingestion.validator import QualityReport


def _fmt_int(n: Any) -> str:
    try:
        return f"{int(n):,}"
    except (TypeError, ValueError):
        return "-"


def _fmt_pct(x: float) -> str:
    return f"{x * 100:.4f}%"


def render_markdown(
    reports: list[QualityReport],
    summary: dict[str, Any] | None = None,
    normalization: list[dict[str, Any]] | None = None,
    label_coverage: dict[str, Any] | None = None,
) -> str:
    lines: list[str] = []
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    lines.append("# 数据质量报告")
    lines.append("")
    lines.append(f"- 生成时间：{now}")
    if summary:
        lines.append(f"- 数据源：`{summary.get('source_id', '-')}`")
        lines.append(f"- 运行 ID：`{summary.get('run_id', '-')}`")
    lines.append("")

    if summary:
        lines.append("## 一、总体概览")
        lines.append("")
        lines.append("| 指标 | 数值 |")
        lines.append("| --- | ---: |")
        for key, label in (
            ("files", "文件数"),
            ("rows_read", "读取记录数"),
            ("rows_valid", "有效记录数"),
            ("rows_quarantined", "隔离记录数"),
            ("rows_duplicate", "全局去重移除"),
            ("rows_in_dwd", "DWD 最终记录数"),
        ):
            lines.append(f"| {label} | {_fmt_int(summary.get(key))} |")
        lines.append("")

    lines.append("## 二、规则执行结果")
    lines.append("")
    for rep in reports:
        lines.append(f"### {rep.source_file}")
        lines.append("")
        lines.append(
            f"总记录 {_fmt_int(rep.rows_total)} ｜ 有效 {_fmt_int(rep.rows_valid)}"
            f" ｜ 隔离 {_fmt_int(rep.rows_quarantined)} ｜ 通过率 {_fmt_pct(rep.pass_rate)}"
        )
        lines.append("")
        lines.append("| 规则 | 名称 | 严重级别 | 状态 | 违规数 | 违规率 | 处置 |")
        lines.append("| --- | --- | --- | --- | ---: | ---: | --- |")
        for r in rep.rule_results:
            action = "隔离" if _is_quarantine(r.rule_id, rep) else "标记"
            lines.append(
                f"| {r.rule_id} | {r.rule_name} | {r.severity} | {r.status} | "
                f"{_fmt_int(r.violation_count)} | {_fmt_pct(r.violation_rate)} | {action} |"
            )
        lines.append("")

    if normalization:
        lines.append("## 三、字段可用性")
        lines.append("")
        lines.append("> 源数据没有的字段记为不可用，下游模块据此降级，不做补造。")
        lines.append("")
        seen: set[tuple[str, str]] = set()
        lines.append("| 文件 | 标准字段 | 是否可用 | 来源列 | 说明 |")
        lines.append("| --- | --- | --- | --- | --- |")
        for rep in normalization:
            for field_name, info in rep.get("field_map", {}).items():
                key = (rep["source_file"], field_name)
                if key in seen:
                    continue
                seen.add(key)
                mark = "✅" if info["available"] else "❌"
                lines.append(
                    f"| {rep['source_file']} | `{field_name}` | {mark} | "
                    f"{info['source_column'] or '-'} | {info['reason'] or '-'} |"
                )
        lines.append("")

    if label_coverage:
        lines.append("## 四、标签覆盖率")
        lines.append("")
        lines.append(
            f"- 覆盖率：**{_fmt_pct(label_coverage.get('coverage_rate', 0))}**"
            f"（已映射 {_fmt_int(label_coverage.get('mapped'))} / "
            f"共 {_fmt_int(label_coverage.get('total'))}）"
        )
        lines.append(f"- 未映射：{_fmt_int(label_coverage.get('unmapped'))}")
        lines.append(f"- 缺失标签：{_fmt_int(label_coverage.get('missing'))}")
        lines.append("")
        by_type = label_coverage.get("by_attack_type", {})
        if by_type:
            lines.append("| 标准攻击类别 | 记录数 |")
            lines.append("| --- | ---: |")
            for k, v in by_type.items():
                lines.append(f"| {k} | {_fmt_int(v)} |")
            lines.append("")
        unmapped = label_coverage.get("unmapped_labels", {})
        if unmapped:
            lines.append("**未能映射的原始标签**（需要补充 labels.yaml）：")
            lines.append("")
            for k, v in unmapped.items():
                lines.append(f"- `{k}`：{_fmt_int(v)} 条")
            lines.append("")

    lines.append("## 五、数值字段质量")
    lines.append("")
    lines.append("| 字段 | 空值率 | Inf 数 | 最小值 | 最大值 | 均值 |")
    lines.append("| --- | ---: | ---: | ---: | ---: | ---: |")
    for rep in reports:
        for field_name, q in list(rep.numeric_quality.items())[:40]:
            lines.append(
                f"| {field_name} | {q['null_rate'] * 100:.2f}% | {int(q['inf_count'])} | "
                f"{q['min']:.4g} | {q['max']:.4g} | {q['mean']:.4g} |"
            )
    lines.append("")
    return "\n".join(lines)


def _is_quarantine(rule_id: str, rep: QualityReport) -> bool:
    from src.ingestion.validator import default_rules

    for spec in default_rules():
        if spec.rule_id == rule_id:
            return spec.quarantine
    return False


def write_report(
    out_dir: str | Path,
    reports: list[QualityReport],
    summary: dict[str, Any] | None = None,
    normalization: list[dict[str, Any]] | None = None,
    label_coverage: dict[str, Any] | None = None,
) -> tuple[Path, Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")

    md = render_markdown(reports, summary, normalization, label_coverage)
    md_path = out / f"dq_report_{stamp}.md"
    md_path.write_text(md, encoding="utf-8")

    payload = {
        "summary": summary or {},
        "label_coverage": label_coverage or {},
        "normalization": normalization or [],
        "reports": [r.to_dict() for r in reports],
    }
    json_path = out / f"dq_report_{stamp}.json"
    json_path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2, default=str), encoding="utf-8"
    )
    return md_path, json_path


def to_frame(reports: list[QualityReport]) -> pd.DataFrame:
    rows = [rec for r in reports for rec in r.to_records()]
    return pd.DataFrame(rows)
