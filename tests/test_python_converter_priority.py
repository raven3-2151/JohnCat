from __future__ import annotations

import base64
import struct
from pathlib import Path

from john_converters.registry import converter_for_path
from john_converters.scripts.hccap2john import convert_hccap_file
from john_converters.scripts.putty2john import convert_putty_file
from john_converters.scripts.racf2john import convert_racf_file
from john_converters.scripts.uaf2john import UAFRecord, convert_uaf_file


JTR_B64_TRANS = bytes.maketrans(
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
    b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
)


def make_hccap(path: Path) -> bytes:
    essid = b"TestNet"
    mac_ap = bytes.fromhex("001122334455")
    mac_sta = bytes.fromhex("66778899aabb")
    nonce_sta = bytes([1]) * 32
    nonce_ap = bytes([2]) * 32
    eapol = bytes(range(32)) + bytes(224)
    keymic = bytes([0xAA]) * 16
    hccap = struct.pack(
        "<36s6s6s32s32s256sII16s",
        essid,
        mac_ap,
        mac_sta,
        nonce_sta,
        nonce_ap,
        eapol,
        32,
        2,
        keymic,
    )
    path.write_bytes(hccap)
    return hccap


def test_hccap_python_converter_matches_john_format(tmp_path: Path) -> None:
    sample = tmp_path / "sample.hccap"
    hccap = make_hccap(sample)
    encoded = base64.b64encode(hccap[36:]).translate(JTR_B64_TRANS).rstrip(b"=").decode("ascii")

    assert convert_hccap_file(sample) == [
        f"TestNet:$WPAPSK$TestNet#{encoded}:66778899aabb:001122334455:001122334455::WPA2:sample.hccap"
    ]


def test_hccapx_python_converter_uses_same_output_shape(tmp_path: Path) -> None:
    sample = tmp_path / "sample.hccapx"
    essid = b"TestNet"
    mac_ap = bytes.fromhex("001122334455")
    mac_sta = bytes.fromhex("66778899aabb")
    nonce_ap = bytes([2]) * 32
    nonce_sta = bytes([1]) * 32
    eapol = bytes(range(32)) + bytes(224)
    keymic = bytes([0xAA]) * 16
    hccapx = struct.pack(
        "<IIBB32sB16s6s32s6s32sH256s",
        0x58504348,
        4,
        0,
        len(essid),
        essid,
        2,
        keymic,
        mac_ap,
        nonce_ap,
        mac_sta,
        nonce_sta,
        32,
        eapol,
    )
    sample.write_bytes(hccapx)

    lines = convert_hccap_file(sample)

    assert len(lines) == 1
    assert lines[0].startswith("TestNet:$WPAPSK$TestNet#")
    assert lines[0].endswith(":66778899aabb:001122334455:001122334455::WPA2:sample.hccapx")


def make_racf_database(path: Path) -> None:
    name = bytes.fromhex("e4e2c5d9")  # USER in EBCDIC
    profile = b"\x02\x00" + bytes([12, 8]) + bytes.fromhex("0123456789abcdef")
    header_len = 20 + len(name)
    record_len = header_len + len(profile)
    data = bytearray(record_len)
    data[7:9] = record_len.to_bytes(2, "big")
    data[9:17] = bytes.fromhex("c2c1e2c540404040")  # BASE four spaces in EBCDIC
    data[17] = 0
    data[18] = len(name)
    data[19] = 0
    data[20 : 20 + len(name)] = name
    data[header_len:] = profile
    path.write_bytes(data)


def test_racf_python_converter_outputs_des_hash(tmp_path: Path) -> None:
    sample = tmp_path / "users.racf"
    make_racf_database(sample)

    assert convert_racf_file(sample) == ["USER:$racf$*USER*0123456789ABCDEF"]


def test_putty_python_converter_outputs_hash(tmp_path: Path) -> None:
    sample = tmp_path / "sample.ppk"
    sample.write_text(
        "\n".join(
            [
                "PuTTY-User-Key-File-2: ssh-rsa",
                "Encryption: aes256-cbc",
                "Comment: hello",
                "Public-Lines: 1",
                "AQIDBA==",
                "Private-Lines: 1",
                "BQYHCAkKCwwNDg8QERITFA==",
                "Private-MAC: 0123456789abcdef",
                "",
            ]
        ),
        encoding="ascii",
    )

    assert convert_putty_file(sample) == [
        "sample:$putty$1*16*1*0*0123456789abcdef*4*01020304*16*05060708090a0b0c0d0e0f1011121314*ssh-rsa*aes256-cbc*hello"
    ]


def test_uaf_python_converter_outputs_hash(tmp_path: Path) -> None:
    from ctypes import addressof, memmove

    sample = tmp_path / "users.uaf"
    record = UAFRecord()
    record.rtype = 1
    record.version = 1
    record.usrdatoff = 644
    memmove(addressof(record) + UAFRecord.username.offset, b"USER                            ", 32)
    record.uic.mem = 100
    record.uic.grp = 200
    record.owner.length = 5
    memmove(addressof(record) + UAFRecord.owner.offset + 1, b"Owner", 5)
    record.defcli.length = 3
    memmove(addressof(record) + UAFRecord.defcli.offset + 1, b"DCL", 3)
    record.salt = 0x1234
    record.encrypt = 2
    record.flags.value = 0x02000000
    record.priv[0] = 0x00108000
    for index, value in enumerate(bytes.fromhex("0123456789abcdef")):
        record.pwd[index] = value
    sample.write_bytes(bytes(record))

    assert convert_uaf_file(sample) == [
        "USER:$V$ALRQcatfM+j-pHQT7HA------D:100:200:Owner:/Users/Normal:DCL"
    ]


def test_registry_prefers_python_for_converted_direct_sources() -> None:
    expected = {
        "volume.vhd": ("bitlocker", "scripts/bitlocker2john.py"),
        "archive.rar": ("rar", "scripts/rar2john.py"),
        "users.racf": ("racf", "scripts/racf2john.py"),
        "vault.kdbx": ("keepass", "scripts/keepass2john.py"),
        "secret.gpg": ("gpg", "scripts/gpg2john.py"),
    }

    for filename, (converter_id, script_name) in expected.items():
        converter = converter_for_path(filename)

        assert converter is not None
        assert converter.id == converter_id
        assert converter.runner == "python-script"
        assert converter.script_name == script_name
        assert converter.is_ready()


def test_registry_records_python_ports_for_extract_only_sources() -> None:
    expected = {
        "disk.dmg": "scripts/dmg2john.py",
        "key.ppk": "scripts/putty2john.py",
        "users.uaf": "scripts/uaf2john.py",
        "wifi.hccap": "scripts/hccap2john.py",
        "wifi.hccapx": "scripts/hccap2john.py",
    }

    for filename, script_name in expected.items():
        converter = converter_for_path(filename)

        assert converter is not None
        assert converter.script_name == script_name
        assert converter.script_path().exists()
