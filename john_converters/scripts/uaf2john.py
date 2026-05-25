#!/usr/bin/env python3
from __future__ import annotations

import argparse
import ctypes
import sys
from pathlib import Path


UAF_RECORD_SIZE = 1412
UAF_RECORD_TYPE_USER = 1
UAF_PWDMIX = 0x02000000
ENC_SET = "-ABCDEFGHIJKLMNOPQRTSUVWXYZ0123456789abcedfghijklmnopqrstuvwxyz+"
RAD50_SET = " ABCDEFGHIJKLMNOPQRSTUVWXYZ$._0123456789"


class UafFormatError(ValueError):
    pass


class UafVString32(ctypes.Structure):
    _fields_ = [("length", ctypes.c_ubyte), ("text", ctypes.c_char * 31)]


class UafVString64(ctypes.Structure):
    _fields_ = [("length", ctypes.c_ubyte), ("text", ctypes.c_char * 63)]


class UafUIC(ctypes.Structure):
    _fields_ = [("mem", ctypes.c_ushort), ("grp", ctypes.c_ushort)]


class UafFlagsBits(ctypes.LittleEndianStructure):
    _fields_ = [
        ("disctly", ctypes.c_uint, 1),
        ("defcli", ctypes.c_uint, 1),
        ("lockpwd", ctypes.c_uint, 1),
        ("restricted", ctypes.c_uint, 1),
        ("disacnt", ctypes.c_uint, 1),
        ("diswelcome", ctypes.c_uint, 1),
        ("dismail", ctypes.c_uint, 1),
        ("nomail", ctypes.c_uint, 1),
        ("genpwd", ctypes.c_uint, 1),
        ("pwd_expired", ctypes.c_uint, 1),
        ("pwd2_expired", ctypes.c_uint, 1),
        ("audit", ctypes.c_uint, 1),
        ("disreport", ctypes.c_uint, 1),
        ("disreconnect", ctypes.c_uint, 1),
        ("autologin", ctypes.c_uint, 1),
        ("disforce_pwd_change", ctypes.c_uint, 1),
        ("captive", ctypes.c_uint, 1),
        ("disimage", ctypes.c_uint, 1),
        ("dispwddic", ctypes.c_uint, 1),
        ("dispwdhis", ctypes.c_uint, 1),
        ("devclsval", ctypes.c_uint, 1),
        ("extauth", ctypes.c_uint, 1),
        ("migratepwd", ctypes.c_uint, 1),
        ("vmsauth", ctypes.c_uint, 1),
        ("dispwdsynch", ctypes.c_uint, 1),
        ("pwdmix", ctypes.c_uint, 1),
    ]


class UafFlags(ctypes.Union):
    _fields_ = [("bits", UafFlagsBits), ("value", ctypes.c_uint)]


class UAFRecord(ctypes.Structure):
    _anonymous_ = ("flags",)
    _fields_ = [
        ("rtype", ctypes.c_ubyte),
        ("version", ctypes.c_ubyte),
        ("usrdatoff", ctypes.c_ushort),
        ("username", ctypes.c_char * 32),
        ("uic", UafUIC),
        ("sub_id", ctypes.c_uint),
        ("parent_id", ctypes.c_uint * 2),
        ("account", ctypes.c_char * 32),
        ("owner", UafVString32),
        ("defdev", UafVString32),
        ("defdir", UafVString64),
        ("lgicmd", UafVString64),
        ("defcli", UafVString32),
        ("clitables", UafVString32),
        ("pwd", ctypes.c_ubyte * 8),
        ("pwd2", ctypes.c_ubyte * 8),
        ("logfails", ctypes.c_ushort),
        ("salt", ctypes.c_ushort),
        ("encrypt", ctypes.c_ubyte),
        ("encrypt2", ctypes.c_ubyte),
        ("pwd_length", ctypes.c_ubyte),
        ("fill_1", ctypes.c_ubyte),
        ("expiration", ctypes.c_int * 2),
        ("pwd_lifetime", ctypes.c_int * 2),
        ("pwd_date", ctypes.c_int * 2),
        ("pwd2_date", ctypes.c_int * 2),
        ("lastlogin_i", ctypes.c_int * 2),
        ("lastlogin_n", ctypes.c_int * 2),
        ("priv", ctypes.c_uint * 2),
        ("def_priv", ctypes.c_uint * 2),
        ("min_class", ctypes.c_char * 20),
        ("max_class", ctypes.c_char * 20),
        ("flags", UafFlags),
        ("fixed_fill", ctypes.c_ubyte * 172),
        ("user_fill", ctypes.c_ubyte * 768),
    ]


assert ctypes.sizeof(UAFRecord) == UAF_RECORD_SIZE


PRIVILEGE_SUMMARIES = (
    ("All", (0x344040A7, 0x000B)),
    ("Objects", (0x02220040, 0x0010)),
    ("System", (0xC0053000, 0x0060)),
    ("Devour", (0x09880E18, 0x0000)),
    ("Group", (0x00000100, 0x0004)),
    ("Normal", (0x00108000, 0x0000)),
    ("None", (0x00000000, 0x0000)),
)


def counted_text(field: UafVString32 | UafVString64) -> str:
    length = int(field.length)
    raw = bytes(field.text[:length])
    return raw.decode("latin-1", errors="replace")


def colon_blow(value: str) -> str:
    return value.replace(":", ".")


def packed_rad50(username: str) -> list[int]:
    padded = username[:12].ljust(12)
    words: list[int] = []
    for index in range(0, 12, 3):
        chunk = padded[index : index + 3]
        digits: list[int] = []
        for char in chunk:
            pos = RAD50_SET.find(char)
            if pos < 0:
                pos = RAD50_SET.find(".")
            digits.append(pos)
        words.append(digits[2] * 1600 + digits[1] * 40 + digits[0])
    return words


def encode_6bit_fields(fields: list[tuple[int, bytes]]) -> str:
    out = ["$V$"]
    accum = 0
    apos = 0

    for field_bits, field_bytes in fields:
        remaining = field_bits
        offset = 0
        while remaining > 0:
            value = field_bytes[offset] if offset < len(field_bytes) else 0
            offset += 1
            accum |= value << apos
            apos += 8 if remaining > 8 else remaining
            remaining -= 8
            while apos >= 6:
                out.append(ENC_SET[accum & 63])
                accum >>= 6
                apos -= 6

    while apos > 0:
        out.append(ENC_SET[accum & 63])
        accum >>= 6
        apos = apos - 6 if apos >= 6 else 0

    return "".join(out)


def encode_uaf_hash(hash_bytes: bytes, algorithm: int, salt: int, username: str, flags: int) -> str:
    packed_name = b"".join(word.to_bytes(2, "little") for word in packed_rad50(username))
    opt = 1 if (flags & UAF_PWDMIX) else 0
    return encode_6bit_fields(
        [
            (64, hash_bytes),
            (8, bytes([algorithm & 0xFF])),
            (16, int(salt).to_bytes(2, "little")),
            (64, packed_name),
            (4, bytes([opt])),
        ]
    )


def privilege_summary(record: UAFRecord) -> str:
    priv0 = int(record.priv[0])
    priv1 = int(record.priv[1])
    for label, (mask0, mask1) in PRIVILEGE_SUMMARIES:
        if (mask0 & priv0) or (mask1 & priv1) or (mask0 == 0 and mask1 == 0):
            return label
    return "None"


def record_lines(record: UAFRecord) -> list[str]:
    if record.rtype != UAF_RECORD_TYPE_USER:
        return []

    username = bytes(record.username).decode("latin-1", errors="replace").rstrip(" ").upper()
    if not username:
        return []
    if len(username) > 12:
        raise UafFormatError("username too long (>12)")

    owner = counted_text(record.owner)
    shell = counted_text(record.defcli)
    prefix = "Disuser" if record.bits.disacnt else ""
    users_dir = "Users" if record.bits.pwdmix else "USERS"
    priv = privilege_summary(record)

    primary_hash = encode_uaf_hash(bytes(record.pwd), int(record.encrypt), int(record.salt), username, int(record.value))
    secondary_present = any(record.pwd2)
    suffix = ".1" if secondary_present else ""

    lines = [
        f"{colon_blow(username)}{suffix}:{primary_hash}:{int(record.uic.mem)}:{int(record.uic.grp)}:"
        f"{colon_blow(owner)}:/{users_dir}{'/' if prefix else ''}{prefix}/{priv}:{colon_blow(shell)}"
    ]

    if secondary_present:
        secondary_hash = encode_uaf_hash(bytes(record.pwd2), int(record.encrypt), int(record.salt), username, int(record.value))
        lines.append(
            f"{colon_blow(username)}{suffix}:{secondary_hash}:{int(record.uic.mem)}:{int(record.uic.grp)}:"
            f"{colon_blow(owner)}:/{users_dir}{'/' if prefix else ''}{prefix}/{priv}:{colon_blow(shell)}"
        )

    return lines


def convert_uaf_bytes(data: bytes) -> list[str]:
    lines: list[str] = []
    usable = len(data) - (len(data) % UAF_RECORD_SIZE)
    for offset in range(0, usable, UAF_RECORD_SIZE):
        record = UAFRecord.from_buffer_copy(data[offset : offset + UAF_RECORD_SIZE])
        lines.extend(record_lines(record))
    return lines


def convert_uaf_file(path: str | Path) -> list[str]:
    return convert_uaf_bytes(Path(path).read_bytes())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Convert fixed-length OpenVMS SYSUAF raw records to John $V$ lines."
    )
    parser.add_argument("files", nargs="+", help="raw SYSUAF record files converted to 1412-byte fixed-length records")
    args = parser.parse_args(argv)

    ok = True
    for file_name in args.files:
        try:
            for line in convert_uaf_file(file_name):
                print(line)
        except Exception as exc:
            ok = False
            print(f"{file_name}: {exc}", file=sys.stderr)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
