from __future__ import annotations

import hashlib
from pathlib import Path

from john_converters.scripts.keepass2john import convert_keepass_file
from johncat_cmd import detect_hashcat_mode, run_converter_for_file


def field16(field_id: int, value: bytes) -> bytes:
    return bytes([field_id]) + len(value).to_bytes(2, "little") + value


def field32(field_id: int, value: bytes) -> bytes:
    return bytes([field_id]) + len(value).to_bytes(4, "little") + value


def make_keepass_v1(path: Path) -> str:
    final_randomseed = bytes.fromhex("11" * 16)
    enc_iv = bytes.fromhex("22" * 16)
    contents_hash = bytes.fromhex("33" * 32)
    transform_seed = bytes.fromhex("44" * 32)
    rounds = 6000
    payload = bytes.fromhex("a1b2c3d4")
    data = bytearray()
    data += (0x9AA2D903).to_bytes(4, "little")
    data += (0xB54BFB65).to_bytes(4, "little")
    data += (2).to_bytes(4, "little")
    data += (0x00030001).to_bytes(4, "little")
    data += final_randomseed
    data += enc_iv
    data += (0).to_bytes(4, "little")
    data += (0).to_bytes(4, "little")
    data += contents_hash
    data += transform_seed
    data += rounds.to_bytes(4, "little")
    data += payload
    path.write_bytes(data)
    return (
        "sample:$keepass$*1*6000*0*"
        f"{final_randomseed.hex()}*{transform_seed.hex()}*{enc_iv.hex()}*{contents_hash.hex()}*1*4*{payload.hex()}"
    )


def make_keepass_v3(path: Path) -> str:
    cipher_id = bytes.fromhex("31c1f2e6") + bytes.fromhex("aa" * 12)
    master_seed = bytes.fromhex("11" * 16)
    transform_seed = bytes.fromhex("22" * 32)
    iv = bytes.fromhex("33" * 16)
    start_bytes = bytes.fromhex("44" * 32)
    encrypted_start = bytes.fromhex("55" * 32)
    header = bytearray()
    header += (0x9AA2D903).to_bytes(4, "little")
    header += (0xB54BFB67).to_bytes(4, "little")
    header += (0x00030001).to_bytes(4, "little")
    header += field16(2, cipher_id)
    header += field16(4, master_seed)
    header += field16(5, transform_seed)
    header += field16(6, (6000).to_bytes(8, "little"))
    header += field16(7, iv)
    header += field16(9, start_bytes)
    header += field16(0, b"\r\n\r\n")
    path.write_bytes(header + encrypted_start)
    return (
        "sample:$keepass$*2*6000*0*"
        f"{master_seed.hex()}*{transform_seed.hex()}*{iv.hex()}*{start_bytes.hex()}*{encrypted_start.hex()}"
    )


def variant_item_bytes(key: str, value: bytes, value_type: int) -> bytes:
    encoded_key = key.encode("utf-8")
    return bytes([value_type]) + len(encoded_key).to_bytes(4, "little") + encoded_key + len(value).to_bytes(4, "little") + value


def make_keepass_v4(path: Path) -> str:
    cipher_id = bytes.fromhex("31c1f2e6") + bytes.fromhex("bb" * 12)
    master_seed = bytes.fromhex("11" * 16)
    transform_seed = bytes.fromhex("22" * 32)
    uuid = bytes.fromhex("c9d9f39a628a4460bf740d08c18a4fea")
    kdf_parameters = bytearray()
    kdf_parameters += (0x0100).to_bytes(2, "little")
    kdf_parameters += variant_item_bytes("$UUID", uuid, 0x42)
    kdf_parameters += variant_item_bytes("R", (7000).to_bytes(8, "little"), 0x05)
    kdf_parameters += variant_item_bytes("S", transform_seed, 0x42)
    kdf_parameters += b"\x00"

    header = bytearray()
    header += (0x9AA2D903).to_bytes(4, "little")
    header += (0xB54BFB67).to_bytes(4, "little")
    header += (0x00040000).to_bytes(4, "little")
    header += field32(2, cipher_id)
    header += field32(4, master_seed)
    header += field32(11, bytes(kdf_parameters))
    header += field32(0, b"\r\n\r\n")
    header_hash = hashlib.sha256(header).digest()
    header_hmac = bytes.fromhex("77" * 32)
    path.write_bytes(header + header_hash + header_hmac)
    return (
        "sample:$keepass$*4*7000*c9d9f39a*0*0*0*"
        f"{master_seed.hex()}*{transform_seed.hex()}*{header.hex()}*{header_hmac.hex()}"
    )


def test_keepass_v1_output(tmp_path: Path) -> None:
    sample = tmp_path / "sample.kdb"
    expected = make_keepass_v1(sample)

    assert convert_keepass_file(sample) == [expected]


def test_keepass_v3_output(tmp_path: Path) -> None:
    sample = tmp_path / "sample.kdbx"
    expected = make_keepass_v3(sample)

    assert convert_keepass_file(sample) == [expected]


def test_keepass_v4_output(tmp_path: Path) -> None:
    sample = tmp_path / "sample.kdbx"
    expected = make_keepass_v4(sample)

    assert convert_keepass_file(sample) == [expected]


def test_johncat_runs_python_keepass_converter(tmp_path: Path) -> None:
    sample = tmp_path / "sample.kdbx"
    make_keepass_v3(sample)

    parsed = run_converter_for_file(sample)

    assert parsed.format_id == "keepass"
    assert parsed.value.startswith("$keepass$*2*6000*0*")


def test_keepass_hashcat_mode_detection(tmp_path: Path) -> None:
    sample = tmp_path / "sample.kdbx"
    make_keepass_v4(sample)

    mode = detect_hashcat_mode(run_converter_for_file(sample).value)

    assert mode.mode == 13400
    assert mode.format_id == "keepass"
