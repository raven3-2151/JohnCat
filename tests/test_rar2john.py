from __future__ import annotations

import hashlib
from pathlib import Path

from john_converters.scripts.rar2john import convert_rar_file
from johncat_cmd import detect_hashcat_mode, run_converter_for_file


def vint(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def make_rar3_hp(path: Path) -> str:
    salt = bytes.fromhex("0011223344556677")
    block = bytes.fromhex("8899aabbccddeeff0011223344556677")
    archive_header = b"\x00\x00\x73\x80\x00\x0d\x00" + b"\x00" * 6
    path.write_bytes(b"Rar!\x1a\x07\x00" + archive_header + salt + block)
    return f"sample.rar:$RAR3$*0*{salt.hex()}*{block.hex()}:0::::sample.rar"


def make_rar3_p(path: Path, method: int = 0x30) -> str:
    name = b"file.txt"
    salt = bytes.fromhex("0102030405060708")
    file_crc = bytes.fromhex("11223344")
    payload = bytes.fromhex("deadbeef")
    flags = 0x8000 | 0x0400 | 0x0004
    head_size = 32 + len(name) + len(salt)
    archive_header = b"\x00\x00\x73\x00\x00\x0d\x00" + b"\x00" * 6
    file_header = bytearray(32)
    file_header[2] = 0x74
    file_header[3:5] = flags.to_bytes(2, "little")
    file_header[5:7] = head_size.to_bytes(2, "little")
    file_header[7:11] = len(payload).to_bytes(4, "little")
    file_header[11:15] = (8).to_bytes(4, "little")
    file_header[16:20] = file_crc
    file_header[24] = 29
    file_header[25] = method
    file_header[26:28] = len(name).to_bytes(2, "little")
    path.write_bytes(b"Rar!\x1a\x07\x00" + archive_header + bytes(file_header) + name + salt + payload)
    return (
        f"sample.rar:$RAR3$*1*{salt.hex()}*{file_crc.hex()}*4*8*1*{payload.hex()}*{method:02x}:1::file.txt"
    )


def make_rar5_head_crypt(path: Path) -> str:
    salt = bytes.fromhex("00112233445566778899aabbccddeeff")
    pswcheck = bytes.fromhex("1122334455667788")
    checksum = hashlib.sha256(pswcheck).digest()[:4]
    initv = bytes.fromhex("8899aabbccddeeff0011223344556677")
    payload = b"\x04" + vint(0) + vint(0) + vint(1) + bytes([15]) + salt + pswcheck + checksum
    data = b"Rar!\x1a\x07\x01\x00" + b"\x00" * 4 + vint(len(payload)) + payload + initv
    path.write_bytes(data)
    return f"sample.rar:$rar5$16${salt.hex()}$15${initv.hex()}$8${pswcheck.hex()}"


def make_rar5_file_crypt(path: Path) -> str:
    salt = bytes.fromhex("00112233445566778899aabbccddeeff")
    pswcheck = bytes.fromhex("1122334455667788")
    initv = bytes.fromhex("8899aabbccddeeff0011223344556677")
    field_payload = vint(1) + vint(0) + vint(1) + bytes([15]) + salt + initv + pswcheck
    extra = vint(len(field_payload)) + field_payload
    name = b"file.txt"
    payload = (
        b"\x02"
        + vint(1)
        + vint(len(extra))
        + vint(0)
        + vint(8)
        + vint(0)
        + vint(0)
        + vint(0)
        + vint(len(name))
        + name
        + extra
    )
    data = b"Rar!\x1a\x07\x01\x00" + b"\x00" * 4 + vint(len(payload)) + payload
    path.write_bytes(data)
    return f"sample.rar:$rar5$16${salt.hex()}$15${initv.hex()}$8${pswcheck.hex()}"


def test_rar3_hp_output(tmp_path: Path) -> None:
    sample = tmp_path / "sample.rar"
    expected = make_rar3_hp(sample)

    assert convert_rar_file(sample) == [expected]


def test_rar3_p_output(tmp_path: Path) -> None:
    sample = tmp_path / "sample.rar"
    expected = make_rar3_p(sample)

    assert convert_rar_file(sample) == [expected]


def test_rar5_head_crypt_output(tmp_path: Path) -> None:
    sample = tmp_path / "sample.rar"
    expected = make_rar5_head_crypt(sample)

    assert convert_rar_file(sample) == [expected]


def test_rar5_file_crypt_output(tmp_path: Path) -> None:
    sample = tmp_path / "sample.rar"
    expected = make_rar5_file_crypt(sample)

    assert convert_rar_file(sample) == [expected]


def test_johncat_runs_python_rar_converter(tmp_path: Path) -> None:
    sample = tmp_path / "sample.rar"
    make_rar3_p(sample, method=0x33)

    parsed = run_converter_for_file(sample)

    assert parsed.format_id == "rar"
    assert parsed.value.startswith("$RAR3$*1*")


def test_rar_hashcat_mode_detection() -> None:
    hp_mode = detect_hashcat_mode("$RAR3$*0*0011223344556677*8899aabbccddeeff0011223344556677")
    store_mode = detect_hashcat_mode("$RAR3$*1*0102030405060708*11223344*4*8*1*deadbeef*30:1::file.txt")
    compressed_mode = detect_hashcat_mode("$RAR3$*1*0102030405060708*11223344*4*8*1*deadbeef*33:1::file.txt")
    rar5_mode = detect_hashcat_mode("$rar5$16$00112233445566778899aabbccddeeff$15$8899aabbccddeeff0011223344556677$8$1122334455667788")

    assert hp_mode.mode == 12500
    assert store_mode.mode == 23700
    assert compressed_mode.mode == 23800
    assert rar5_mode.mode == 13000
