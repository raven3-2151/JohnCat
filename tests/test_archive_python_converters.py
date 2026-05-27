from __future__ import annotations

from pathlib import Path

import py7zr
import pytest

from john_converters.registry import converter_for_path, supported_suffixes
from johncat_cmd import detect_hashcat_mode, run_converter_for_file
from test_zip2john import make_legacy_encrypted_zip


def make_encrypted_7z(path: Path) -> None:
    content = path.parent / "secret.txt"
    content.write_text("johncat encrypted archive sample", encoding="utf-8")
    with py7zr.SevenZipFile(path, "w", password="pass") as archive:
        archive.write(content, "secret.txt")


def test_zipx_uses_python_zip_converter(tmp_path: Path) -> None:
    sample = tmp_path / "legacy.zipx"
    make_legacy_encrypted_zip(sample)

    converter = converter_for_path(sample)
    parsed = run_converter_for_file(sample)

    assert converter is not None
    assert converter.id == "zip"
    assert converter.script_name == "scripts/zip2john.py"
    assert parsed.value.startswith("$pkzip$")
    assert ".zipx" in supported_suffixes()


def test_zip_sfx_exe_uses_python_sfx_converter(tmp_path: Path) -> None:
    archive = tmp_path / "legacy.zip"
    sample = tmp_path / "legacy-sfx.exe"
    make_legacy_encrypted_zip(archive)
    sample.write_bytes(b"MZ" + b"\x00" * 510 + archive.read_bytes())

    converter = converter_for_path(sample)
    parsed = run_converter_for_file(sample)

    assert converter is not None
    assert converter.id == "sfx"
    assert converter.script_name == "scripts/sfx2john.py"
    assert parsed.value.startswith("$pkzip$")
    assert ".exe" in supported_suffixes()


def test_7z_uses_python_converter_and_detects_hashcat_mode(tmp_path: Path) -> None:
    sample = tmp_path / "encrypted.7z"
    make_encrypted_7z(sample)

    converter = converter_for_path(sample)
    parsed = run_converter_for_file(sample)
    mode = detect_hashcat_mode(parsed.value)

    assert converter is not None
    assert converter.id == "7zip"
    assert converter.runner == "python-script"
    assert converter.script_name == "scripts/7z2john.py"
    assert parsed.value.startswith("$7z$")
    assert mode.mode == 11600
    assert ".7z" in supported_suffixes()


def test_7z_sfx_exe_uses_python_sfx_converter(tmp_path: Path) -> None:
    archive = tmp_path / "encrypted.7z"
    sample = tmp_path / "encrypted-sfx.exe"
    make_encrypted_7z(archive)
    sample.write_bytes(b"MZ" + b"\x00" * 510 + archive.read_bytes())

    parsed = run_converter_for_file(sample)

    assert parsed.value.startswith("$7z$")
    assert detect_hashcat_mode(parsed.value).mode == 11600


def test_zpaq_has_explicit_no_hashcat_support_message(tmp_path: Path) -> None:
    sample = tmp_path / "archive.zpaq"
    sample.write_bytes(b"7kSt")

    converter = converter_for_path(sample)

    assert converter is not None
    assert converter.id == "zpaq"
    assert converter.script_name == "scripts/zpaq2john.py"
    with pytest.raises(RuntimeError, match="不能为该格式生成可直接运行的 hashcat 命令"):
        run_converter_for_file(sample)
