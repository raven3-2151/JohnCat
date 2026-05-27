#!/usr/bin/env python3
from __future__ import annotations

import argparse
import sys


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Report ZPAQ support status.")
    parser.add_argument("zpaq_files", nargs="+")
    args = parser.parse_args(argv)
    for zpaq_file in args.zpaq_files:
        print(
            f"! {zpaq_file}: ZPAQ 暂无可直接交给 hashcat 的 John/hashcat hash 输出；"
            "当前 hashcat 6.2.5 模式表也没有 ZPAQ 模式。",
            file=sys.stderr,
        )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
