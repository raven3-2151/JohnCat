#!/usr/bin/env python3
#
# Python ZIP converter for JohnCat, implemented from the ZIP APPNOTE and the
# John Jumbo zip2john.c output format. The upstream C source is kept in
# john_converters/sources/zip2john.c for reference.
#
# Redistribution and use in source and binary forms, with or without
# modification, are permitted.
from __future__ import annotations

import argparse
import struct
import sys
from dataclasses import dataclass, replace
from pathlib import Path


FLAG_ENCRYPTED = 0x0001
FLAG_LOCAL_SIZE_UNKNOWN = 0x0008
MAX_PKZ_FILES = 8
AES_AUTHENTICATION_CODE_LENGTH = 10
AES_PASSWORD_VERIFICATION_LENGTH = 2
MAX_BLOB_INLINE_SIZE = 0x400000000


class ZipFormatError(ValueError):
    pass


@dataclass
class AesExtra:
    vendor_version: int
    strength: int
    compression_method: int


@dataclass
class ZipEntry:
    version: int
    flags: int
    compression_method: int
    mod_time: int
    mod_date: int
    crc: int
    compressed_size: int
    uncompressed_size: int
    file_name: str
    local_header_offset: int
    extra: bytes = b""
    zip64: bool = False
    aes: AesExtra | None = None
    data_offset: int = 0
    local_extra_length: int = 0
    checksum: str = ""
    hash_data: bytes = b""
    local_name_length: int = 0

    @property
    def offex(self) -> int:
        return 30 + self.local_name_length + self.local_extra_length


def _u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def _u64(data: bytes, offset: int) -> int:
    return struct.unpack_from("<Q", data, offset)[0]


def _decode_name(raw: bytes, flags: int) -> str:
    encoding = "utf-8" if flags & 0x0800 else "cp437"
    return raw.decode(encoding, errors="replace")


def _iter_extra_fields(extra: bytes):
    offset = 0
    while offset + 4 <= len(extra):
        field_id, field_size = struct.unpack_from("<HH", extra, offset)
        offset += 4
        field_data = extra[offset : offset + field_size]
        if len(field_data) != field_size:
            break
        yield field_id, field_data
        offset += field_size


def _apply_extra_fields(entry: ZipEntry, extra: bytes, is_local: bool) -> ZipEntry:
    updated = entry
    for field_id, field_data in _iter_extra_fields(extra):
        if field_id == 0x0001:
            values_offset = 0
            compressed_size = updated.compressed_size
            uncompressed_size = updated.uncompressed_size
            local_header_offset = updated.local_header_offset

            if updated.uncompressed_size == 0xFFFFFFFF and values_offset + 8 <= len(field_data):
                uncompressed_size = _u64(field_data, values_offset)
                values_offset += 8
            if updated.compressed_size == 0xFFFFFFFF and values_offset + 8 <= len(field_data):
                compressed_size = _u64(field_data, values_offset)
                values_offset += 8
            if (not is_local) and updated.local_header_offset == 0xFFFFFFFF and values_offset + 8 <= len(field_data):
                local_header_offset = _u64(field_data, values_offset)

            updated = replace(
                updated,
                compressed_size=compressed_size,
                uncompressed_size=uncompressed_size,
                local_header_offset=local_header_offset,
                zip64=True,
            )
        elif field_id == 0x9901 and len(field_data) >= 7:
            vendor_version, vendor_id, strength, compression_method = struct.unpack_from("<H2sBH", field_data, 0)
            if vendor_id == b"AE":
                updated = replace(
                    updated,
                    aes=AesExtra(
                        vendor_version=vendor_version,
                        strength=strength,
                        compression_method=compression_method,
                    ),
                )
    return updated


def _find_eocd(data: bytes) -> int:
    min_offset = max(0, len(data) - (22 + 65535))
    offset = data.rfind(b"PK\x05\x06", min_offset)
    if offset < 0:
        raise ZipFormatError("Did not find End Of Central Directory.")
    if offset + 22 > len(data):
        raise ZipFormatError("Truncated End Of Central Directory.")
    return offset


def _central_directory_info(data: bytes) -> tuple[int, int]:
    eocd = _find_eocd(data)
    disk_no, cd_disk, disk_records, total_records, _cd_size, cd_offset, _comment_len = struct.unpack_from(
        "<HHHHIIH", data, eocd + 4
    )
    if disk_no != 0 or cd_disk != 0:
        raise ZipFormatError("Multipart ZIP archives are not supported.")

    if total_records == 0xFFFF or cd_offset == 0xFFFFFFFF:
        locator_offset = data.rfind(b"PK\x06\x07", 0, eocd)
        if locator_offset >= 0 and locator_offset + 20 <= len(data):
            zip64_eocd_offset = _u64(data, locator_offset + 8)
            if zip64_eocd_offset + 56 <= len(data) and data[zip64_eocd_offset : zip64_eocd_offset + 4] == b"PK\x06\x06":
                total_records = _u64(data, zip64_eocd_offset + 32)
                cd_offset = _u64(data, zip64_eocd_offset + 48)

    return total_records, cd_offset


def _zip_payload_offset(data: bytes) -> int:
    offset = data.find(b"PK\x03\x04")
    return offset if offset >= 0 else 0


def _read_central_entries(data: bytes) -> list[ZipEntry]:
    total_records, offset = _central_directory_info(data)
    payload_offset = _zip_payload_offset(data)
    if (offset + 4 > len(data) or data[offset : offset + 4] != b"PK\x01\x02") and payload_offset:
        adjusted = payload_offset + offset
        if adjusted + 4 <= len(data) and data[adjusted : adjusted + 4] == b"PK\x01\x02":
            offset = adjusted
    entries: list[ZipEntry] = []

    for _ in range(total_records):
        if offset + 46 > len(data) or data[offset : offset + 4] != b"PK\x01\x02":
            raise ZipFormatError(f"Did not find Central Directory File Header at offset {offset}.")

        (
            _version_made,
            version_needed,
            flags,
            compression_method,
            mod_time,
            mod_date,
            crc,
            compressed_size,
            uncompressed_size,
            name_len,
            extra_len,
            comment_len,
            _disk_start,
            _internal_attrs,
            _external_attrs,
            local_header_offset,
        ) = struct.unpack_from("<HHHHHHIIIHHHHHII", data, offset + 4)
        name_start = offset + 46
        name_end = name_start + name_len
        extra_end = name_end + extra_len
        comment_end = extra_end + comment_len
        if comment_end > len(data):
            raise ZipFormatError("Truncated Central Directory File Header.")

        raw_name = data[name_start:name_end]
        extra = data[name_end:extra_end]
        entry = ZipEntry(
            version=version_needed & 0xFF,
            flags=flags,
            compression_method=compression_method,
            mod_time=mod_time,
            mod_date=mod_date,
            crc=crc,
            compressed_size=compressed_size,
            uncompressed_size=uncompressed_size,
            file_name=_decode_name(raw_name, flags),
            local_header_offset=local_header_offset,
            extra=extra,
        )
        entries.append(_apply_extra_fields(entry, extra, is_local=False))
        offset = comment_end

    return entries


def _load_local_entry(data: bytes, entry: ZipEntry) -> ZipEntry:
    offset = entry.local_header_offset
    payload_offset = _zip_payload_offset(data)
    if (offset + 4 > len(data) or data[offset : offset + 4] != b"PK\x03\x04") and payload_offset:
        adjusted = payload_offset + offset
        if adjusted + 4 <= len(data) and data[adjusted : adjusted + 4] == b"PK\x03\x04":
            offset = adjusted
    if offset + 30 > len(data) or data[offset : offset + 4] != b"PK\x03\x04":
        raise ZipFormatError(f"Did not find local file header for {entry.file_name} at {offset}.")

    (
        version_needed,
        flags,
        compression_method,
        mod_time,
        mod_date,
        crc,
        compressed_size,
        uncompressed_size,
        name_len,
        extra_len,
    ) = struct.unpack_from("<HHHHHIIIHH", data, offset + 4)
    name_start = offset + 30
    name_end = name_start + name_len
    extra_end = name_end + extra_len
    if extra_end > len(data):
        raise ZipFormatError("Truncated local file header.")

    raw_name = data[name_start:name_end]
    extra = data[name_end:extra_end]
    local = replace(
        entry,
        version=version_needed & 0xFF,
        flags=flags,
        compression_method=compression_method,
        mod_time=mod_time,
        mod_date=mod_date,
        file_name=_decode_name(raw_name, flags) if raw_name else entry.file_name,
        local_header_offset=offset,
        data_offset=extra_end,
        local_name_length=name_len,
        local_extra_length=extra_len,
    )
    if not (flags & FLAG_LOCAL_SIZE_UNKNOWN) and not entry.zip64:
        local = replace(
            local,
            crc=crc,
            compressed_size=compressed_size,
            uncompressed_size=uncompressed_size,
        )
    return _apply_extra_fields(local, extra, is_local=True)


def _sanitize_field(value: str) -> str:
    return value.replace(":", " ")


def _basename(path: Path) -> str:
    return path.name


def _checksum(entry: ZipEntry) -> str:
    if entry.flags & FLAG_LOCAL_SIZE_UNKNOWN:
        return f"{entry.mod_time >> 8:02x}{entry.mod_time & 0xFF:02x}"
    return f"{(entry.crc >> 24) & 0xFF:02x}{(entry.crc >> 16) & 0xFF:02x}"


def _process_aes(data: bytes, zip_path: Path, entry: ZipEntry) -> str | None:
    if entry.compression_method != 99:
        return None
    if entry.aes is None:
        return None
    if entry.aes.vendor_version < 1 or entry.aes.vendor_version > 2:
        return None
    if entry.aes.strength < 1 or entry.aes.strength > 3:
        return None

    salt_length = 4 + 4 * entry.aes.strength
    blob_start = entry.data_offset
    blob_end = blob_start + entry.compressed_size
    blob = data[blob_start:blob_end]
    needed = salt_length + AES_PASSWORD_VERIFICATION_LENGTH + AES_AUTHENTICATION_CODE_LENGTH
    if len(blob) < needed:
        return None

    salt = blob[:salt_length]
    verifier = blob[salt_length : salt_length + AES_PASSWORD_VERIFICATION_LENGTH]
    encrypted_data = blob[salt_length + AES_PASSWORD_VERIFICATION_LENGTH : -AES_AUTHENTICATION_CODE_LENGTH]
    auth_code = blob[-AES_AUTHENTICATION_CODE_LENGTH:]
    real_compressed_length = len(encrypted_data)
    if real_compressed_length > MAX_BLOB_INLINE_SIZE:
        data_field = f"ZFILE*{zip_path}*{entry.local_header_offset:x}*{entry.data_offset + salt_length + 2:x}"
    else:
        data_field = encrypted_data.hex()

    bname = _basename(zip_path)
    return (
        f"{bname}/{entry.file_name}:$zip2$*0*{entry.aes.strength:x}*0*"
        f"{salt.hex()}*{verifier.hex()}*{real_compressed_length:x}*{data_field}*"
        f"{auth_code.hex()}*$/zip2$:{entry.file_name}:{bname}:{zip_path}"
    )


def _legacy_candidate(data: bytes, entry: ZipEntry) -> ZipEntry | None:
    if not (entry.flags & FLAG_ENCRYPTED):
        return None
    if entry.version not in {10, 20, 45}:
        return None
    if entry.compression_method not in {0, 8}:
        return None
    if entry.uncompressed_size < 4:
        return None

    data_start = entry.data_offset
    data_end = data_start + entry.compressed_size
    hash_data = data[data_start:data_end]
    if len(hash_data) != entry.compressed_size:
        return None

    return replace(entry, checksum=_checksum(entry), hash_data=hash_data)


def _pkzip_line(zip_path: Path, candidates: list[ZipEntry], checksum_only: bool = False) -> str | None:
    if not candidates:
        return None

    candidates = sorted(candidates, key=lambda item: item.compressed_size)[:MAX_PKZ_FILES]
    check_bytes = 1 if any(item.version >= 20 for item in candidates) else 2
    bname = _basename(zip_path)
    filenames = ", ".join(item.file_name for item in candidates)

    if len(candidates) == 1:
        prefix_name = _sanitize_field(candidates[0].file_name)
        line = f"{bname}/{prefix_name}:$pkzip${len(candidates):x}*{check_bytes:x}*"
    else:
        line = f"{bname}:$pkzip${len(candidates):x}*{check_bytes:x}*"

    start_index = 0 if checksum_only else 1
    for item in candidates[start_index:]:
        inline_len = min(12 + 24, item.compressed_size)
        line += (
            f"1*0*{item.compression_method:x}*{inline_len:x}*{item.checksum}*"
            f"{item.hash_data[:inline_len].hex()}*"
        )

    first = candidates[0]
    if not checksum_only:
        line += (
            f"2*0*{first.compressed_size:x}*{first.uncompressed_size:x}*{first.crc:x}*"
            f"{first.local_header_offset:x}*{first.offex:x}*{first.compression_method:x}*"
            f"{first.compressed_size:x}*{first.checksum}*{first.hash_data.hex()}*"
        )

    safe_filenames = _sanitize_field(filenames)
    if len(candidates) > 1:
        line += f"$/pkzip$::{bname}:{safe_filenames}:{zip_path}"
    else:
        line += f"$/pkzip$:{safe_filenames}:{bname}::{zip_path}"
    return line


def convert_zip(zip_path: str | Path, only_file: str | None = None, checksum_only: bool = False) -> list[str]:
    path = Path(zip_path)
    data = path.read_bytes()
    entries = _read_central_entries(data)
    legacy_candidates: list[ZipEntry] = []
    output: list[str] = []

    for central_entry in entries:
        entry = _load_local_entry(data, central_entry)
        if only_file is not None and entry.file_name != only_file:
            continue

        aes_line = _process_aes(data, path, entry)
        if aes_line:
            output.append(aes_line)
            continue

        legacy = _legacy_candidate(data, entry)
        if legacy:
            legacy_candidates.append(legacy)

    pkzip_line = _pkzip_line(path, legacy_candidates, checksum_only=checksum_only)
    if pkzip_line:
        output.append(pkzip_line)
    return output


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Convert encrypted ZIP files to John/hashcat hashes.")
    parser.add_argument("-a", dest="ascii_file", default=None, help=argparse.SUPPRESS)
    parser.add_argument("-o", dest="only_file", default=None, help="Only use this file from the ZIP archive.")
    parser.add_argument("-c", dest="checksum_only", action="store_true", help="Create checksum-only PKZIP hashes.")
    parser.add_argument("-s", dest="scan", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("zip_files", nargs="+")
    args = parser.parse_args(argv)

    status = 0
    for zip_file in args.zip_files:
        try:
            for line in convert_zip(zip_file, only_file=args.only_file, checksum_only=args.checksum_only):
                print(line)
        except Exception as exc:
            print(f"! {zip_file}: {exc}", file=sys.stderr)
            status = 1
    return status


if __name__ == "__main__":
    raise SystemExit(main())
