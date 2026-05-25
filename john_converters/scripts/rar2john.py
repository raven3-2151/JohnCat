#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import sys
from dataclasses import dataclass
from pathlib import Path


RAR3_MAGIC = b"Rar!\x1a\x07\x00"
RAR5_MAGIC = b"Rar!\x1a\x07\x01\x00"

HFL_EXTRA = 1
HFL_DATA = 2
CRYPT_VERSION = 0
CHFL_CRYPT_PSWCHECK = 1
CRYPT5_KDF_LG2_COUNT_MAX = 24
SIZE_SALT50 = 16
SIZE_PSWCHECK = 8
SIZE_PSWCHECK_CSUM = 4
SIZE_INITV = 16
HEAD_FILE = 0x02
HEAD_SERVICE = 0x03
HEAD_CRYPT = 0x04
HEAD_ENDARC = 0x05
FHEXTRA_CRYPT = 0x01
FHEXTRA_CRYPT_PSWCHECK = 0x01
FHFL_DIRECTORY = 0x0001
FHFL_UTIME = 0x0002
FHFL_CRC32 = 0x0004


class RarFormatError(ValueError):
    pass


@dataclass
class Rar3Candidate:
    file_name: str
    salt: bytes
    file_crc: bytes
    pack_size: int
    unp_size: int
    method: int
    ciphertext: bytes


def _u16(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset : offset + 2], "little")


def _u32(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset : offset + 4], "little")


def _find_magic(data: bytes) -> tuple[str, int]:
    if data.startswith(RAR3_MAGIC):
        return ("rar3", 0)
    if data.startswith(RAR5_MAGIC):
        return ("rar5", 0)

    rar5_index = data.find(RAR5_MAGIC)
    if rar5_index >= 0:
        return ("rar5", rar5_index)
    rar3_index = data.find(RAR3_MAGIC)
    if rar3_index >= 0:
        return ("rar3", rar3_index)
    raise RarFormatError("not a RAR file")


def _decode_name(raw: bytes) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1", errors="replace")


def _prefer_new_candidate(best: Rar3Candidate | None, candidate: Rar3Candidate) -> bool:
    if best is None:
        return True

    best_threshold = 4 if best.method > 0x30 else 1
    candidate_threshold = 4 if candidate.method > 0x30 else 1
    skip_candidate = (
        (best.pack_size < candidate.pack_size and best.unp_size >= best_threshold)
        or (best.unp_size > candidate.unp_size and candidate.unp_size < candidate_threshold)
        or (
            best.pack_size == candidate.pack_size
            and (
                (best.unp_size > candidate.unp_size and candidate.unp_size < 8)
                or (best.unp_size <= candidate.unp_size and best.unp_size >= 8)
            )
        )
    )
    return not skip_candidate


def _format_rar3_hp(name: str, tail_block: bytes) -> str:
    if len(tail_block) != 24:
        raise RarFormatError("RAR3 -hp archive tail is truncated")
    return f"{name}:$RAR3$*0*{tail_block[:8].hex()}*{tail_block[8:].hex()}:0::::{name}"


def _format_rar3_p(name: str, candidate: Rar3Candidate) -> str:
    return (
        f"{name}:$RAR3$*1*{candidate.salt.hex()}*{candidate.file_crc.hex()}*{candidate.pack_size}*"
        f"{candidate.unp_size}*1*{candidate.ciphertext.hex()}*{candidate.method:02x}:1::{candidate.file_name}"
    )


def convert_rar3_bytes(data: bytes, filename: str, start: int = 0) -> list[str]:
    pos = start + len(RAR3_MAGIC)
    if pos + 13 > len(data):
        raise RarFormatError("RAR3 archive header is truncated")

    archive_hdr = data[pos : pos + 13]
    pos += 13
    if archive_hdr[2] != 0x73:
        raise RarFormatError("invalid RAR3 archive header")

    archive_flags = _u16(archive_hdr, 3)
    archive_head_size = _u16(archive_hdr, 5)
    if archive_head_size < 13:
        raise RarFormatError("invalid RAR3 main header size")
    pos += archive_head_size - 13
    base_name = Path(filename).name

    if archive_flags & 0x0080:
        if len(data) - pos < 24:
            raise RarFormatError("RAR3 -hp archive is too short")
        return [_format_rar3_hp(base_name, data[-24:])]

    best: Rar3Candidate | None = None
    while pos + 32 <= len(data):
        header = data[pos : pos + 32]
        pos += 32
        header_type = header[2]
        if header_type not in {0x74, 0x7A}:
            break

        head_flags = _u16(header, 3)
        if not (head_flags & 0x8000):
            break

        head_size = _u16(header, 5)
        if head_size < 32:
            raise RarFormatError("invalid RAR3 file header size")

        pack_size = _u32(header, 7)
        unp_size = _u32(header, 11)
        ext_time_size = head_size - 32

        if head_flags & 0x100:
            if pos + 8 > len(data):
                raise RarFormatError("RAR3 64-bit size extension is truncated")
            pack_size += _u32(data, pos) << 32
            pos += 4
            unp_size += _u32(data, pos) << 32
            pos += 4
            ext_time_size -= 8

        file_name_size = _u16(header, 26)
        if pos + file_name_size > len(data):
            raise RarFormatError("RAR3 file name is truncated")
        file_name_raw = data[pos : pos + file_name_size]
        pos += file_name_size
        ext_time_size -= file_name_size

        name_bytes = file_name_raw.split(b"\0", 1)[0]
        file_name = _decode_name(name_bytes)

        salt = b""
        if head_flags & 0x400:
            if pos + 8 > len(data):
                raise RarFormatError("RAR3 salt is truncated")
            salt = data[pos : pos + 8]
            pos += 8
            ext_time_size -= 8

        if head_flags & 0x1000:
            if ext_time_size < 0 or pos + ext_time_size > len(data):
                raise RarFormatError("RAR3 extended time block is truncated")
            pos += ext_time_size

        data_pos = pos
        if head_flags & 0x10:
            pos += pack_size
            continue
        if ((head_flags & 0xE0) >> 5) == 7:
            pos += pack_size
            continue
        if not (head_flags & 0x04):
            pos += pack_size
            continue
        if header[24] < 29:
            pos += pack_size
            continue
        if pos + pack_size > len(data):
            raise RarFormatError("RAR3 encrypted payload is truncated")

        candidate = Rar3Candidate(
            file_name=file_name,
            salt=salt,
            file_crc=header[16:20],
            pack_size=pack_size,
            unp_size=unp_size,
            method=header[25],
            ciphertext=data[data_pos : data_pos + pack_size],
        )
        if _prefer_new_candidate(best, candidate):
            best = candidate
        pos += pack_size

    if best is None:
        raise RarFormatError("did not find a valid encrypted RAR3 candidate")
    return [_format_rar3_p(base_name, best)]


def _read_vuint(data: bytes, offset: int) -> tuple[int, int]:
    value = 0
    shift = 0
    for index in range(10):
        if offset + index >= len(data):
            raise RarFormatError("RAR5 vint is truncated")
        byte = data[offset + index]
        value |= (byte & 0x7F) << shift
        if byte & 0x80 == 0:
            return value, index + 1
        shift += 7
    raise RarFormatError("RAR5 vint is too long")


def _parse_rar5_extra(base_name: str, extra: bytes) -> str | None:
    offset = 0
    while offset < len(extra):
        field_size, size_len = _read_vuint(extra, offset)
        offset += size_len
        field_end = offset + field_size
        if field_end > len(extra):
            raise RarFormatError("RAR5 extra block is truncated")
        field_type, type_len = _read_vuint(extra, offset)
        cursor = offset + type_len
        if field_type == FHEXTRA_CRYPT:
            _enc_version, consumed = _read_vuint(extra, cursor)
            cursor += consumed
            flags, consumed = _read_vuint(extra, cursor)
            cursor += consumed
            if not (flags & FHEXTRA_CRYPT_PSWCHECK):
                raise RarFormatError("RAR5 extra encryption block without password check is not supported")
            if cursor + 1 + SIZE_SALT50 + SIZE_INITV + SIZE_PSWCHECK > field_end:
                raise RarFormatError("RAR5 extra encryption block is truncated")
            lg2count = extra[cursor]
            cursor += 1
            salt = extra[cursor : cursor + SIZE_SALT50]
            cursor += SIZE_SALT50
            initv = extra[cursor : cursor + SIZE_INITV]
            cursor += SIZE_INITV
            pswcheck = extra[cursor : cursor + SIZE_PSWCHECK]
            return f"{base_name}:$rar5${SIZE_SALT50}${salt.hex()}${lg2count}${initv.hex()}${SIZE_PSWCHECK}${pswcheck.hex()}"
        offset = field_end
    return None


def convert_rar5_bytes(data: bytes, filename: str, start: int = 0) -> list[str]:
    base_name = Path(filename).name
    pos = start + len(RAR5_MAGIC)
    encrypted_headers = False
    rar5_iterations = 0
    rar5_salt = b""
    pswcheck = b""

    while pos < len(data):
        if encrypted_headers:
            if pos + SIZE_INITV > len(data):
                raise RarFormatError("RAR5 encrypted header IV is truncated")
            initv = data[pos : pos + SIZE_INITV]
            return [f"{base_name}:$rar5${SIZE_SALT50}${rar5_salt.hex()}${rar5_iterations}${initv.hex()}${SIZE_PSWCHECK}${pswcheck.hex()}"]

        if pos + 4 > len(data):
            break
        _head_crc = _u32(data, pos)
        pos += 4
        block_size, consumed = _read_vuint(data, pos)
        pos += consumed
        head_size = block_size + 4 + consumed
        if pos >= len(data):
            raise RarFormatError("RAR5 block is truncated")
        header_type = data[pos]
        pos += 1
        flags, consumed = _read_vuint(data, pos)
        pos += consumed
        extra_size = 0
        data_size = 0
        if flags & HFL_EXTRA:
            extra_size, consumed = _read_vuint(data, pos)
            pos += consumed
        if flags & HFL_DATA:
            data_size, consumed = _read_vuint(data, pos)
            pos += consumed

        if header_type == HEAD_CRYPT:
            crypt_version, consumed = _read_vuint(data, pos)
            pos += consumed
            if crypt_version > CRYPT_VERSION:
                raise RarFormatError("unsupported RAR5 crypt version")
            enc_flags, consumed = _read_vuint(data, pos)
            pos += consumed
            if pos + 1 + SIZE_SALT50 > len(data):
                raise RarFormatError("RAR5 crypt header is truncated")
            rar5_iterations = data[pos]
            pos += 1
            if rar5_iterations > CRYPT5_KDF_LG2_COUNT_MAX:
                raise RarFormatError("RAR5 PBKDF2 iteration count too large")
            rar5_salt = data[pos : pos + SIZE_SALT50]
            pos += SIZE_SALT50
            if enc_flags & CHFL_CRYPT_PSWCHECK:
                if pos + SIZE_PSWCHECK + SIZE_PSWCHECK_CSUM > len(data):
                    raise RarFormatError("RAR5 password check block is truncated")
                pswcheck = data[pos : pos + SIZE_PSWCHECK]
                pos += SIZE_PSWCHECK
                checksum = data[pos : pos + SIZE_PSWCHECK_CSUM]
                pos += SIZE_PSWCHECK_CSUM
                if hashlib.sha256(pswcheck).digest()[:SIZE_PSWCHECK_CSUM] != checksum:
                    raise RarFormatError("RAR5 password check checksum mismatch")
            else:
                raise RarFormatError("RAR5 crypt header without password check is not supported")
            encrypted_headers = True
        elif header_type in {HEAD_FILE, HEAD_SERVICE}:
            file_flags, consumed = _read_vuint(data, pos)
            pos += consumed
            _unp_size, consumed = _read_vuint(data, pos)
            pos += consumed
            _file_attr, consumed = _read_vuint(data, pos)
            pos += consumed
            if file_flags & FHFL_UTIME:
                pos += 4
            if file_flags & FHFL_CRC32:
                pos += 4
            _comp_info, consumed = _read_vuint(data, pos)
            pos += consumed
            _host_os, consumed = _read_vuint(data, pos)
            pos += consumed
            name_size, consumed = _read_vuint(data, pos)
            pos += consumed
            pos += name_size
            if extra_size:
                extra = data[pos : pos + extra_size]
                if len(extra) != extra_size:
                    raise RarFormatError("RAR5 extra area is truncated")
                line = _parse_rar5_extra(base_name, extra)
                if line:
                    return [line]
        elif header_type == HEAD_ENDARC:
            break

        block_start = pos - (head_size - 4 - consumed)
        pos = (block_start - 4 - consumed) + head_size + data_size

    raise RarFormatError("did not find a valid encrypted RAR5 candidate")


def convert_rar_bytes(data: bytes, filename: str) -> list[str]:
    kind, start = _find_magic(data)
    if kind == "rar5":
        return convert_rar5_bytes(data, filename, start)
    return convert_rar3_bytes(data, filename, start)


def convert_rar_file(path: str | Path) -> list[str]:
    input_path = Path(path)
    return convert_rar_bytes(input_path.read_bytes(), input_path.name)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Convert RAR3/RAR5 archives to John $RAR3$/$rar5$ lines.")
    parser.add_argument("files", nargs="+", help="RAR files")
    args = parser.parse_args(argv)

    ok = True
    for file_name in args.files:
        try:
            for line in convert_rar_file(file_name):
                print(line)
        except Exception as exc:
            ok = False
            print(f"{file_name}: {exc}", file=sys.stderr)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
