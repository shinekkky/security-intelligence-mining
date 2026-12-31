"""生成 CIC-IDS2017 同构的测试数据。

用途只有一个：在拿到真实数据之前，把数据管道跑通并验证规则是否真的会触发。
生成的数据**不是**真实流量，任何模型指标都不能拿它当结论——
所以文件名统一带 synthetic 前缀，数据源配置里也标记为 test_only。

默认会故意注入这些缺陷，用来验证 12 条规则确实生效：
    非法 IP、负持续时间、越界端口、不可解析时间、空标签、
    未知标签、重复记录、NaN 数值
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

COLUMNS = [
    "Flow ID", "Source IP", "Source Port", "Destination IP", "Destination Port",
    "Protocol", "Timestamp", "Flow Duration", "Total Fwd Packets",
    "Total Backward Packets", "Total Length of Fwd Packets",
    "Total Length of Bwd Packets", "Fwd Packet Length Mean",
    "Bwd Packet Length Mean", "Flow Bytes/s", "Flow Packets/s",
    "Flow IAT Mean", "Flow IAT Std", "SYN Flag Count", "ACK Flag Count",
    "PSH Flag Count", "URG Flag Count", "Average Packet Size",
    "Active Mean", "Idle Mean", "Label",
]

# 标签写法刻意模仿真实数据集：包含 en dash（在 latin-1 下会变成乱码）
LABEL_BENIGN = "BENIGN"
LABEL_PROFILES = {
    "BRUTE_FORCE": {"ports": [21, 22], "label": "FTP-Patator"},
    "PORT_SCAN": {"ports": list(range(20, 200)), "label": "PortScan"},
    "DOS": {"ports": [80, 443], "label": "DoS Hulk"},
    "DDOS": {"ports": [80], "label": "DDoS"},
    "BOT": {"ports": [8080, 6667], "label": "Bot"},
    "WEB": {"ports": [80, 443], "label": "Web Attack – Brute Force"},
    "INFIL": {"ports": [445, 3389], "label": "Infilteration"},
}


def _ip(rng: np.random.Generator, prefix: str, n: int) -> list[str]:
    return [f"{prefix}.{rng.integers(1, 254)}" for _ in range(n)]


def _block(rng: np.random.Generator, n: int, kind: str, start: pd.Timestamp) -> pd.DataFrame:
    prof = LABEL_PROFILES.get(kind)
    label = LABEL_BENIGN if prof is None else prof["label"]
    ports = [80, 443, 53] if prof is None else prof["ports"]

    src = _ip(rng, "192.168.10", n)
    dst = _ip(rng, "10.0.0", n)
    dst_port = rng.choice(ports, size=n)

    if kind == "PORT_SCAN":
        duration = rng.integers(1, 50, size=n)
        fwd = rng.integers(1, 3, size=n)
        bwd = np.zeros(n, dtype=np.int64)
    elif kind in {"DOS", "DDOS"}:
        duration = rng.integers(500_000, 5_000_000, size=n)
        fwd = rng.integers(500, 5000, size=n)
        bwd = rng.integers(0, 200, size=n)
    elif kind == "BRUTE_FORCE":
        duration = rng.integers(10_000, 200_000, size=n)
        fwd = rng.integers(5, 40, size=n)
        bwd = rng.integers(3, 30, size=n)
    else:
        duration = rng.integers(1_000, 2_000_000, size=n)
        fwd = rng.integers(1, 120, size=n)
        bwd = rng.integers(0, 100, size=n)

    fwd_bytes = fwd * rng.integers(40, 400, size=n)
    bwd_bytes = bwd * rng.integers(40, 400, size=n)
    offsets = np.cumsum(rng.integers(0, 30, size=n)).astype("timedelta64[s]")

    df = pd.DataFrame(
        {
            "Flow ID": [
                f"{s}-{d}-{sp}-{dp}-6"
                for s, d, sp, dp in zip(src, dst, rng.integers(1024, 65000, n), dst_port)
            ],
            "Source IP": src,
            "Source Port": rng.integers(1024, 65000, size=n),
            "Destination IP": dst,
            "Destination Port": dst_port,
            "Protocol": 6,
            "Timestamp": start + offsets,
            "Flow Duration": duration,
            "Total Fwd Packets": fwd,
            "Total Backward Packets": bwd,
            "Total Length of Fwd Packets": fwd_bytes,
            "Total Length of Bwd Packets": bwd_bytes,
            "Fwd Packet Length Mean": (fwd_bytes / np.maximum(fwd, 1)),
            "Bwd Packet Length Mean": (bwd_bytes / np.maximum(bwd, 1)),
            "Flow Bytes/s": (fwd_bytes + bwd_bytes) / np.maximum(duration, 1) * 1e6,
            "Flow Packets/s": (fwd + bwd) / np.maximum(duration, 1) * 1e6,
            "Flow IAT Mean": duration / np.maximum(fwd + bwd, 1),
            "Flow IAT Std": rng.random(n) * duration / np.maximum(fwd + bwd, 1),
            "SYN Flag Count": rng.integers(0, 2, size=n),
            "ACK Flag Count": rng.integers(0, 3, size=n),
            "PSH Flag Count": rng.integers(0, 2, size=n),
            "URG Flag Count": rng.integers(0, 2, size=n),
            "Average Packet Size": (fwd_bytes + bwd_bytes) / np.maximum(fwd + bwd, 1),
            "Active Mean": duration / 4,
            "Idle Mean": duration / 8,
            "Label": label,
        }
    )
    return df[COLUMNS]


def build(rng: np.random.Generator, rows: int) -> tuple[pd.DataFrame, pd.DataFrame]:
    """生成两个文件的数据。第二个文件里混入第一个文件的 50 行（跨文件重复）。"""
    shares = [
        ("BENIGN", 0.62), ("DOS", 0.12), ("PORT_SCAN", 0.10), ("BRUTE_FORCE", 0.06),
        ("DDOS", 0.04), ("BOT", 0.03), ("WEB", 0.02), ("INFIL", 0.01),
    ]
    start1 = pd.Timestamp("2017-07-03 09:00:00")
    start2 = pd.Timestamp("2017-07-05 14:00:00")

    def _mix(start: pd.Timestamp, total: int) -> pd.DataFrame:
        blocks = []
        for kind, share in shares:
            n = max(1, int(total * share))
            blocks.append(_block(rng, n, "BENIGN" if kind == "BENIGN" else kind, start))
        return pd.concat(blocks, ignore_index=True)

    file1 = _mix(start1, rows)
    file2 = _mix(start2, rows // 2)
    file2 = pd.concat([file2, file1.sample(50, random_state=7)], ignore_index=True)
    return file1, file2


def inject_defects(df: pd.DataFrame, rng: np.random.Generator) -> pd.DataFrame:
    """制造一批已知质量的坏记录，用来验证规则会不会触发。"""
    df = df.copy()
    # 先转成字符串列，pandas 3 不再允许往 datetime 列里塞非法值
    df["Timestamp"] = (
        pd.to_datetime(df["Timestamp"])
        .dt.strftime("%Y-%m-%d %H:%M:%S")
        .astype(object)
    )
    n = len(df)

    def idx(k: int) -> np.ndarray:
        return rng.choice(n, size=k, replace=False)

    df.loc[idx(3), "Source IP"] = "192.168.1.999"          # DQ02
    df.loc[idx(2), "Flow Duration"] = -1                    # DQ06
    df.loc[idx(2), "Destination Port"] = 70000              # DQ03
    df.loc[idx(1), "Timestamp"] = "not-a-date"              # DQ05
    df.loc[idx(1), "Label"] = None                          # DQ10 (MISSING)
    df.loc[idx(1), "Label"] = "UnknownAttack"               # DQ10 (UNMAPPED)
    df.loc[idx(2), "Flow Bytes/s"] = np.nan                 # DQ11

    dupes = df.sample(5, random_state=11)
    return pd.concat([df, dupes], ignore_index=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="生成 CIC-IDS2017 同构测试数据")
    parser.add_argument("--out-dir", default="data/raw/synthetic", help="输出目录")
    parser.add_argument("--rows", type=int, default=30000, help="每个文件的大致行数")
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    rng = np.random.default_rng(args.seed)
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)

    file1, file2 = build(rng, args.rows)
    file1 = inject_defects(file1, rng)

    p1 = out / "synthetic_monday.csv"
    p2 = out / "synthetic_wednesday.csv"
    file1.to_csv(p1, index=False, encoding="cp1252")
    file2.to_csv(p2, index=False, encoding="cp1252")

    # 第三份是 p1 的字节级副本，用来验证文件级 SHA256 去重
    p3 = out / "synthetic_monday_copy.csv"
    p3.write_bytes(p1.read_bytes())

    print(f"已生成 {len(file1):,} 行 -> {p1}")
    print(f"已生成 {len(file2):,} 行 -> {p2}  (含 50 行跨文件重复)")
    print(f"已生成字节级副本 -> {p3}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
