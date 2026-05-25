from __future__ import annotations

import base64
from pathlib import Path

from john_converters.scripts.gpg2john import convert_gpg_file
from johncat_cmd import detect_hashcat_mode, run_converter_for_file


def mpi(raw: bytes) -> bytes:
    value = int.from_bytes(raw, "big")
    bits = value.bit_length() if value else 0
    return bits.to_bytes(2, "big") + raw


def encode_new_length(length: int) -> bytes:
    if length < 192:
        return bytes([length])
    if length < 8384:
        length -= 192
        return bytes([(length >> 8) + 192, length & 0xFF])
    return b"\xff" + length.to_bytes(4, "big")


def packet(tag: int, body: bytes) -> bytes:
    return bytes([0xC0 | tag]) + encode_new_length(len(body)) + body


def make_secret_key_file(path: Path) -> str:
    salt = bytes.fromhex("0011223344556677")
    iv = bytes.fromhex("8899aabbccddeeff0011223344556677")
    encrypted = bytes.fromhex("cafebabedeadbeef00112233445566778899aabb")
    n = bytes.fromhex("d3c4b5a69788")
    e = bytes.fromhex("010001")
    user_id = "Alice <alice@example.com>".encode("utf-8")
    coded_count = 96
    count = (16 + (coded_count & 15)) << ((coded_count >> 4) + 6)

    secret_key_body = bytearray()
    secret_key_body += bytes([4])
    secret_key_body += (0).to_bytes(4, "big")
    secret_key_body += bytes([1])
    secret_key_body += mpi(n)
    secret_key_body += mpi(e)
    secret_key_body += bytes([254])
    secret_key_body += bytes([9])
    secret_key_body += bytes([3, 2]) + salt + bytes([coded_count])
    secret_key_body += iv
    secret_key_body += encrypted

    data = packet(5, bytes(secret_key_body)) + packet(13, user_id)
    path.write_bytes(data)
    return (
        "Alice:$gpg$*1*20*48*cafebabedeadbeef00112233445566778899aabb*3*254*2*9*16*"
        "8899aabbccddeeff0011223344556677*65536*0011223344556677:::Alice <alice@example.com>::sample.gpg"
    )


def make_ascii_armored_secret_key(path: Path) -> str:
    binary_path = path.with_suffix(".gpg")
    expected = make_secret_key_file(binary_path)
    encoded = base64.encodebytes(binary_path.read_bytes()).decode("ascii")
    path.write_text(
        "-----BEGIN PGP PRIVATE KEY BLOCK-----\n"
        "Version: Test\n"
        "\n"
        f"{encoded}"
        "-----END PGP PRIVATE KEY BLOCK-----\n",
        encoding="ascii",
    )
    binary_path.unlink()
    return expected.replace("sample.gpg", "sample.asc")


def make_symmetric_message(path: Path) -> str:
    salt = bytes.fromhex("0102030405060708")
    ciphertext = bytes.fromhex("deadbeef01234567")
    coded_count = 96
    count = (16 + (coded_count & 15)) << ((coded_count >> 4) + 6)

    session_body = bytes([4, 9, 3, 2]) + salt + bytes([coded_count])
    encrypted_body = bytes([1]) + ciphertext
    path.write_bytes(packet(3, session_body) + packet(18, encrypted_body))
    return f"$gpg$*0*8*{ciphertext.hex()}*3*18*2*9*{count}*{salt.hex()}"


def test_gpg_secret_key_output(tmp_path: Path) -> None:
    sample = tmp_path / "sample.gpg"
    expected = make_secret_key_file(sample)

    assert convert_gpg_file(sample) == [expected]


def test_ascii_armored_gpg_secret_key_output(tmp_path: Path) -> None:
    sample = tmp_path / "sample.asc"
    expected = make_ascii_armored_secret_key(sample)

    assert convert_gpg_file(sample) == [expected]


def test_gpg_symmetric_message_output(tmp_path: Path) -> None:
    sample = tmp_path / "message.gpg"
    expected = make_symmetric_message(sample)

    assert convert_gpg_file(sample) == [expected]


def test_johncat_runs_python_gpg_converter(tmp_path: Path) -> None:
    sample = tmp_path / "sample.gpg"
    make_secret_key_file(sample)

    parsed = run_converter_for_file(sample)

    assert parsed.format_id == "gpg"
    assert parsed.value == (
        "$gpg$*1*20*48*cafebabedeadbeef00112233445566778899aabb*3*254*2*9*16*"
        "8899aabbccddeeff0011223344556677*65536*0011223344556677"
    )


def test_gpg_hashcat_mode_detection(tmp_path: Path) -> None:
    sample = tmp_path / "message.gpg"
    make_symmetric_message(sample)

    mode = detect_hashcat_mode(run_converter_for_file(sample).value)

    assert mode.mode == 17010
    assert mode.format_id == "gpg"
