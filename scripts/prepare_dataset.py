"""校验并解压下载的数据包。

为什么要有这一步：
- 1GB 的压缩包下到一半、被代理截断、或者解压时混进别的目录，都会在
  后面变成很难排查的问题。先校验 MD5 再解压，能省掉一次全流程重跑。
- 压缩包内容不可信：只提取 .csv，拒绝绝对路径和 `..` 跳转（zip slip）。

用法：
    python scripts/prepare_dataset.py ^
        --zip IDS-2017-DATA/GeneratedLabelledFlows.zip ^
        --md5-file IDS-2017-DATA/GeneratedLabelledFlows.md5 ^
        --out data/raw/cicids2017

    # 只校验不解压
    python scripts/prepare_dataset.py --zip ... --md5 5ca3f8... --check-only
"""

from __future__ import annotations

import argparse
import hashlib
import sys
import zipfile
from pathlib import Path, PurePosixPath

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.common.utils import human_bytes  # noqa: E402

MAX_UNCOMPRESSED = 20 * 1024**3  # 20 GB 上限，防止异常压缩包写爆磁盘


def md5_of(path: Path, chunk: int = 8 * 1024 * 1024) -> str:
    digest = hashlib.md5()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(chunk), b""):
            digest.update(block)
    return digest.hexdigest()


def read_expected(md5: str | None, md5_file: str | None) -> str | None:
    if md5:
        return md5.strip().lower()
    if md5_file:
        text = Path(md5_file).read_text(encoding="utf-8", errors="replace").strip()
        if not text:
            return None
        return text.split()[0].strip().lower()  # 格式：<hash>  <filename>
    return None


def is_unsafe(name: str) -> bool:
    pure = PurePosixPath(name.replace("\\", "/"))
    if pure.is_absolute() or pure.drive:
        return True
    return any(part == ".." for part in pure.parts)


def main() -> int:
    parser = argparse.ArgumentParser(description="校验并解压数据压缩包")
    parser.add_argument("--zip", required=True, help="压缩包路径")
    parser.add_argument("--md5", default=None, help="期望的 MD5 值")
    parser.add_argument("--md5-file", default=None, help="提供 MD5 的 .md5 文件")
    parser.add_argument("--out", default=None, help="解压目标目录")
    parser.add_argument("--check-only", action="store_true", help="只校验，不解压")
    parser.add_argument("--force", action="store_true", help="目标目录非空时仍然解压")
    args = parser.parse_args()

    archive = Path(args.zip)
    if not archive.exists():
        print(f"[×] 文件不存在: {archive}")
        return 1

    size = archive.stat().st_size
    print(f"[*] 文件: {archive.name}  ({human_bytes(size)})")

    expected = read_expected(args.md5, args.md5_file)
    print("[*] 计算 MD5（大文件需要几十秒）...")
    actual = md5_of(archive)
    print(f"    实际: {actual}")
    if expected:
        print(f"    期望: {expected}")
        if actual != expected:
            print("[×] 校验失败：文件不完整或已损坏，请重新下载。")
            return 2
        print("[√] MD5 校验通过")
    else:
        print("[!] 未提供期望值，跳过比对（不代表文件没问题）")

    if args.check_only:
        return 0

    if not zipfile.is_zipfile(archive):
        print("[×] 不是有效的 zip 文件")
        return 3

    out_dir = Path(args.out) if args.out else archive.with_suffix("")
    if out_dir.exists() and any(out_dir.iterdir()) and not args.force:
        print(f"[!] 目标目录非空: {out_dir}（加 --force 覆盖）")
        return 4
    out_dir.mkdir(parents=True, exist_ok=True)

    extracted: list[Path] = []
    skipped: list[str] = []
    total_uncompressed = 0

    with zipfile.ZipFile(archive) as zf:
        infos = zf.infolist()
        total_uncompressed = sum(i.file_size for i in infos)
        print(f"[*] 压缩包内 {len(infos)} 个条目，解压后约 {human_bytes(total_uncompressed)}")
        if total_uncompressed > MAX_UNCOMPRESSED:
            print("[×] 解压后体积异常，已中止")
            return 5

        for info in infos:
            name = info.filename
            if info.is_dir():
                continue
            if is_unsafe(name):
                print(f"[!] 跳过可疑路径: {name}")
                skipped.append(name)
                continue
            if not name.lower().endswith(".csv"):
                skipped.append(name)
                continue
            base = PurePosixPath(name.replace("\\", "/")).name
            # macOS 压缩会产生 ._xxx.csv 资源分叉文件，是二进制，不是数据
            if base.startswith("._") or base.startswith("."):
                skipped.append(name)
                continue
            target = out_dir / base
            if target.exists() and target.stat().st_size == info.file_size:
                print(f"[=] 已存在，跳过: {target.name}")
                continue
            with zf.open(info) as src, target.open("wb") as dst:
                while chunk := src.read(1024 * 1024):
                    dst.write(chunk)
            extracted.append(target)

    print(f"\n[√] 解压完成：{len(extracted)} 个 CSV -> {out_dir}")
    if skipped:
        print(f"[!] 未解压 {len(skipped)} 个非 CSV 条目，例如: {skipped[:3]}")
    print("\n下一步：")
    print(f"  python scripts/inspect_dataset.py --input {out_dir}")
    print(f"  python scripts/ingest_data.py --source cicids2017 --input {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
