#!/usr/bin/env python3
from __future__ import annotations

import argparse
import sys
from pathlib import Path


T_DES = 1
T_KDFAES = 2

EBCDIC_TO_ASCII = [
    0,
    1,
    2,
    3,
    156,
    9,
    134,
    127,
    151,
    141,
    142,
    11,
    12,
    13,
    14,
    15,
    16,
    17,
    18,
    19,
    157,
    133,
    8,
    135,
    24,
    25,
    146,
    143,
    28,
    29,
    30,
    31,
    128,
    129,
    130,
    131,
    132,
    10,
    23,
    27,
    136,
    137,
    138,
    139,
    140,
    5,
    6,
    7,
    144,
    145,
    22,
    147,
    148,
    149,
    150,
    4,
    152,
    153,
    154,
    155,
    20,
    21,
    158,
    26,
    32,
    160,
    161,
    162,
    163,
    164,
    165,
    166,
    167,
    168,
    91,
    46,
    60,
    40,
    43,
    33,
    38,
    169,
    170,
    171,
    172,
    173,
    174,
    175,
    176,
    177,
    93,
    36,
    42,
    41,
    59,
    94,
    45,
    47,
    178,
    179,
    180,
    181,
    182,
    183,
    184,
    185,
    124,
    44,
    37,
    95,
    62,
    63,
    186,
    187,
    188,
    189,
    190,
    191,
    192,
    193,
    194,
    96,
    58,
    35,
    64,
    39,
    61,
    34,
    195,
    97,
    98,
    99,
    100,
    101,
    102,
    103,
    104,
    105,
    196,
    197,
    198,
    199,
    200,
    201,
    202,
    106,
    107,
    108,
    109,
    110,
    111,
    112,
    113,
    114,
    203,
    204,
    205,
    206,
    207,
    208,
    209,
    126,
    115,
    116,
    117,
    118,
    119,
    120,
    121,
    122,
    210,
    211,
    212,
    213,
    214,
    215,
    216,
    217,
    218,
    219,
    220,
    221,
    222,
    223,
    224,
    225,
    226,
    227,
    228,
    229,
    230,
    231,
    123,
    65,
    66,
    67,
    68,
    69,
    70,
    71,
    72,
    73,
    232,
    233,
    234,
    235,
    236,
    237,
    125,
    74,
    75,
    76,
    77,
    78,
    79,
    80,
    81,
    82,
    238,
    239,
    240,
    241,
    242,
    243,
    92,
    159,
    83,
    84,
    85,
    86,
    87,
    88,
    89,
    90,
    244,
    245,
    246,
    247,
    248,
    249,
    48,
    49,
    50,
    51,
    52,
    53,
    54,
    55,
    56,
    57,
    250,
    251,
    252,
    253,
    254,
    255,
]


def ebcdic_text(raw: bytes) -> str:
    out: list[str] = []
    for value in raw:
        if value == 0x02:
            break
        out.append(chr(EBCDIC_TO_ASCII[value]))
    return "".join(out)


def _process_user_record(record: bytes, profile_name: bytes) -> str | None:
    offset = 0
    found = 0
    des_hash = b""
    kdfaes_hash = b""

    while offset + 2 <= len(record):
        field_number = record[offset]
        field_length = record[offset + 1]
        data_offset = 2

        if field_length >> 7 == 1:
            if offset + 5 > len(record):
                break
            field_length = int.from_bytes(record[offset + 1 : offset + 5], "big")
            data_offset = 5

        data_start = offset + data_offset
        data_end = data_start + field_length
        if data_end > len(record):
            break

        field_data = record[data_start:data_end]
        if data_offset == 2 and field_number == 12 and field_length == 8:
            des_hash = field_data
            found = T_DES
        elif data_offset == 2 and field_number == 100 and field_length == 40:
            kdfaes_hash = field_data
            found = T_KDFAES

        offset = data_end

    if found == 0:
        return None

    user = ebcdic_text(profile_name)
    if found == T_DES:
        return f"{user}:$racf$*{user}*{des_hash.hex().upper()}"
    return f"{user}:$racf$*{user}*{kdfaes_hash.hex().upper()}{des_hash.hex().upper()}"


def convert_racf_bytes(data: bytes) -> list[str]:
    lines: list[str] = []
    size = len(data)
    index = 7

    while index + 3 < size:
        if (
            data[index - 7 : index + 1] == bytes.fromhex("c2c1e2c540404040")
            and data[index + 1] == 0
            and data[index + 2] < 9
            and data[index + 3] == 0
        ):
            user_record_address = index - 16
            if user_record_address < 0 or index < 9:
                index += 1
                continue

            user_record_length = (data[index - 9] << 8) + data[index - 8]
            profile_name_length = data[index + 2]
            profile_name_start = index + 4
            profile_name_end = profile_name_start + profile_name_length
            header_length = profile_name_end - user_record_address
            profile_length = user_record_length - header_length
            profile_start = user_record_address + header_length
            profile_end = profile_start + profile_length

            if profile_name_end <= size and profile_length > 0 and profile_end <= size:
                profile = data[profile_start:profile_end]
                if profile and profile[0] == 0x02:
                    line = _process_user_record(profile, data[profile_name_start:profile_name_end])
                    if line:
                        lines.append(line)

        index += 1

    return lines


def convert_racf_file(path: str | Path) -> list[str]:
    return convert_racf_bytes(Path(path).read_bytes())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Convert RACF binary database files to John $racf$ lines.")
    parser.add_argument("files", nargs="+", help="RACF binary database files")
    args = parser.parse_args(argv)

    ok = True
    for file_name in args.files:
        try:
            for line in convert_racf_file(file_name):
                print(line)
        except Exception as exc:
            ok = False
            print(f"{file_name}: {exc}", file=sys.stderr)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
