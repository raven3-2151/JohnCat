from __future__ import annotations

import binascii
import io
import struct
import zipfile
from pathlib import Path

from john_converters.registry import converter_for_path, supported_suffixes
from john_converters.scripts.zip2john import convert_zip
from johncat_cmd import detect_hashcat_mode, run_converter_for_file


def make_plain_zip(path: Path) -> None:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("plain.txt", "not encrypted")


def make_legacy_encrypted_zip(path: Path) -> None:
    filename = b"secret.txt"
    encrypted_data = bytes(range(12)) + b"encrypted payload bytes"
    crc = 0x12345678
    compressed_size = len(encrypted_data)
    uncompressed_size = 42
    mod_time = 0x4A3B
    mod_date = 0x5C2D
    flags = 0x0001
    method = 0
    version = 10

    local = struct.pack(
        "<IHHHHHIIIHH",
        0x04034B50,
        version,
        flags,
        method,
        mod_time,
        mod_date,
        crc,
        compressed_size,
        uncompressed_size,
        len(filename),
        0,
    )
    central = struct.pack(
        "<IHHHHHHIIIHHHHHII",
        0x02014B50,
        0x031E,
        version,
        flags,
        method,
        mod_time,
        mod_date,
        crc,
        compressed_size,
        uncompressed_size,
        len(filename),
        0,
        0,
        0,
        0,
        0,
        0,
    )
    local_record = local + filename + encrypted_data
    central_record = central + filename
    eocd = struct.pack(
        "<IHHHHIIH",
        0x06054B50,
        0,
        0,
        1,
        1,
        len(central_record),
        len(local_record),
        0,
    )
    path.write_bytes(local_record + central_record + eocd)


def make_aes_zip(path: Path) -> None:
    filename = b"aes.txt"
    salt = bytes.fromhex("0011223344556677")
    verifier = bytes.fromhex("8899")
    encrypted_payload = bytes.fromhex("aabbccddeeff")
    auth_code = bytes.fromhex("0102030405060708090a")
    file_data = salt + verifier + encrypted_payload + auth_code
    crc = 0
    compressed_size = len(file_data)
    uncompressed_size = 99
    mod_time = 0x1111
    mod_date = 0x2222
    flags = 0x0001
    method = 99
    version = 20
    aes_extra = struct.pack("<HHH2sBH", 0x9901, 7, 2, b"AE", 1, 8)

    local = struct.pack(
        "<IHHHHHIIIHH",
        0x04034B50,
        version,
        flags,
        method,
        mod_time,
        mod_date,
        crc,
        compressed_size,
        uncompressed_size,
        len(filename),
        len(aes_extra),
    )
    central = struct.pack(
        "<IHHHHHHIIIHHHHHII",
        0x02014B50,
        0x031E,
        version,
        flags,
        method,
        mod_time,
        mod_date,
        crc,
        compressed_size,
        uncompressed_size,
        len(filename),
        len(aes_extra),
        0,
        0,
        0,
        0,
        0,
    )
    local_record = local + filename + aes_extra + file_data
    central_record = central + filename + aes_extra
    eocd = struct.pack(
        "<IHHHHIIH",
        0x06054B50,
        0,
        0,
        1,
        1,
        len(central_record),
        len(local_record),
        0,
    )
    path.write_bytes(local_record + central_record + eocd)


def test_plain_zip_has_no_hash(tmp_path: Path) -> None:
    sample = tmp_path / "plain.zip"
    make_plain_zip(sample)

    assert convert_zip(sample) == []


def test_legacy_zip_outputs_pkzip_hash(tmp_path: Path) -> None:
    sample = tmp_path / "legacy.zip"
    make_legacy_encrypted_zip(sample)

    lines = convert_zip(sample)

    assert len(lines) == 1
    line = lines[0]
    expected_data = (bytes(range(12)) + b"encrypted payload bytes").hex()
    assert line.startswith("legacy.zip/secret.txt:$pkzip$1*2*")
    assert "*2*0*23*2a*12345678*0*28*0*" in line
    assert f"*23*1234*{expected_data}*" in line
    assert line.endswith("$/pkzip$:secret.txt:legacy.zip::" + str(sample))


def test_aes_zip_outputs_zip2_hash(tmp_path: Path) -> None:
    sample = tmp_path / "aes.zip"
    make_aes_zip(sample)

    lines = convert_zip(sample)

    assert lines == [
        "aes.zip/aes.txt:$zip2$*0*1*0*0011223344556677*8899*6*aabbccddeeff*0102030405060708090a*$/zip2$:aes.txt:aes.zip:"
        + str(sample)
    ]


def test_registry_prefers_python_zip_converter() -> None:
    converter = converter_for_path("archive.zip")

    assert converter is not None
    assert converter.id == "zip"
    assert converter.runner == "python-script"
    assert converter.script_name == "scripts/zip2john.py"
    assert ".zip" in supported_suffixes()


def test_staged_converters_are_ready() -> None:
    python_with_fallback_expected = {
        "key.asc": "gpg",
        "archive.rar": "rar",
        "users.racf": "racf",
        "vault.kdbx": "keepass",
    }

    for filename, converter_id in python_with_fallback_expected.items():
        converter = converter_for_path(filename)

        assert converter is not None
        assert converter.id == converter_id
        assert converter.runner == "python-script"
        assert converter.is_ready()
        assert converter.script_path().exists()
        assert converter.binary_path().exists()


def test_johncat_runs_python_zip_converter(tmp_path: Path) -> None:
    sample = tmp_path / "legacy.zip"
    make_legacy_encrypted_zip(sample)

    parsed = run_converter_for_file(sample)

    assert parsed.format_id == "zip"
    assert parsed.value.startswith("$pkzip$1*2*")


def test_zip_hashcat_mode_detection(tmp_path: Path) -> None:
    legacy = tmp_path / "legacy.zip"
    aes = tmp_path / "aes.zip"
    make_legacy_encrypted_zip(legacy)
    make_aes_zip(aes)

    legacy_mode = detect_hashcat_mode(run_converter_for_file(legacy).value)
    aes_mode = detect_hashcat_mode(run_converter_for_file(aes).value)

    assert legacy_mode.mode == 17210
    assert aes_mode.mode == 13600


def test_racf_hashcat_mode_detection() -> None:
    mode = detect_hashcat_mode("USER:$racf$*USER*0123456789ABCDEF")

    assert mode.mode == 8500
    assert mode.format_id == "racf"
