#!/usr/bin/env python3
from __future__ import annotations

import argparse
import sys
from pathlib import Path

try:
    from john_converters.scripts.zip2john import convert_zip
except Exception:  # pragma: no cover - direct script fallback
    from zip2john import convert_zip  # type: ignore


ZIP_MARKERS = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x06\x06")
SEVEN_ZIP_MAGIC = b"7z\xbc\xaf\x27\x1c"


def _convert_7z(path: Path) -> list[str]:
    import importlib.util

    script_path = Path(__file__).with_name("7z2john.py")
    spec = importlib.util.spec_from_file_location("johncat_7z2john", script_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"无法加载 7z Python 转换器：{script_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.convert_7z(path)


def convert_sfx(path: str | Path) -> list[str]:
    source_path = Path(path)
    data = source_path.read_bytes()
    if any(marker in data for marker in ZIP_MARKERS):
        return convert_zip(source_path)
    if SEVEN_ZIP_MAGIC in data:
        return _convert_7z(source_path)
    raise ValueError("EXE 不是 ZIP/7z 自解压压缩包，或当前暂不支持这种安装包格式。")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Convert ZIP/7z self-extracting EXE archives to John/hashcat hashes.")
    parser.add_argument("sfx_files", nargs="+")
    args = parser.parse_args(argv)

    status = 0
    for sfx_file in args.sfx_files:
        try:
            lines = convert_sfx(sfx_file)
            if not lines:
                print(f"! {sfx_file}: 没有找到可转换的加密压缩数据。", file=sys.stderr)
                status = 1
            for line in lines:
                print(line)
        except Exception as exc:
            print(f"! {sfx_file}: {exc}", file=sys.stderr)
            status = 1
    return status


if __name__ == "__main__":
    raise SystemExit(main())
