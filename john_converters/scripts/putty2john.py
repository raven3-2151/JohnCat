#!/usr/bin/env python3
from __future__ import annotations

import argparse
import base64
import binascii
import sys
from pathlib import Path


class PuttyFormatError(ValueError):
    pass


def _split_header(line: str) -> tuple[str, str]:
    if ": " not in line:
        raise PuttyFormatError("file format error")
    return line.split(": ", 1)


def _read_blob(lines: list[str], index: int, line_count: int) -> tuple[bytes, int]:
    if line_count < 0 or line_count > 1024 * 1024:
        raise PuttyFormatError("invalid blob line count")

    chunks = bytearray()
    for _ in range(line_count):
        if index >= len(lines):
            raise PuttyFormatError("unexpected end of file")
        line = lines[index]
        index += 1
        if len(line) % 4 != 0 or len(line) > 64:
            raise PuttyFormatError("invalid base64 blob line")
        try:
            chunks.extend(base64.b64decode(line, validate=True))
        except binascii.Error as exc:
            raise PuttyFormatError("invalid base64 blob line") from exc
    return bytes(chunks), index


def convert_putty_text(text: str, filename: str) -> list[str]:
    lines = text.splitlines()
    index = 0

    def read_expected_header(expected: str | None = None) -> tuple[str, str]:
        nonlocal index
        if index >= len(lines):
            raise PuttyFormatError("unexpected end of file")
        header, body = _split_header(lines[index])
        index += 1
        if expected is not None and header != expected:
            raise PuttyFormatError("file format error")
        return header, body

    header, algorithm = read_expected_header()
    if header == "PuTTY-User-Key-File-2":
        old_format = 0
    elif header == "PuTTY-User-Key-File-1":
        old_format = 1
    else:
        raise PuttyFormatError("not a PuTTY SSH-2 private key")

    _header, encryption = read_expected_header("Encryption")
    if encryption == "aes256-cbc":
        cipher = 1
        cipher_block = 16
    elif encryption == "none":
        return []
    else:
        raise PuttyFormatError("unsupported encryption")

    _header, comment = read_expected_header("Comment")
    _header, public_lines_text = read_expected_header("Public-Lines")
    public_blob, index = _read_blob(lines, index, int(public_lines_text))
    _header, private_lines_text = read_expected_header("Private-Lines")
    private_blob, index = _read_blob(lines, index, int(private_lines_text))

    mac_header, mac = read_expected_header()
    if mac_header == "Private-MAC":
        is_mac = 1
    elif mac_header == "Private-Hash" and old_format:
        is_mac = 0
    else:
        raise PuttyFormatError("file format error")

    if len(private_blob) % cipher_block:
        raise PuttyFormatError("private blob length is not aligned to cipher block size")

    stem = Path(filename).name
    if stem.lower().endswith(".ppk"):
        stem = stem[:-4]

    line = (
        f"{stem}:$putty${cipher}*{cipher_block}*{is_mac}*{old_format}*{mac}*"
        f"{len(public_blob)}*{public_blob.hex()}*{len(private_blob)}*{private_blob.hex()}"
    )
    if not old_format:
        line += f"*{algorithm}*{encryption}*{comment}"
    return [line]


def convert_putty_file(path: str | Path) -> list[str]:
    input_path = Path(path)
    return convert_putty_text(input_path.read_text(encoding="utf-8", errors="replace"), input_path.name)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Convert encrypted PuTTY PPK files to John $putty$ lines.")
    parser.add_argument("files", nargs="+", help="PuTTY .ppk files")
    args = parser.parse_args(argv)

    ok = True
    for file_name in args.files:
        try:
            for line in convert_putty_file(file_name):
                print(line)
        except Exception as exc:
            ok = False
            print(f"{file_name}: {exc}", file=sys.stderr)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
