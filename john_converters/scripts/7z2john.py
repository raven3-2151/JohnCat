#!/usr/bin/env python3
#
# Python 7z converter for JohnCat. It covers common AES-encrypted 7z archives
# with readable headers and 7z SFX payloads. Header-encrypted 7z archives still
# need the upstream Perl 7z2john implementation for now.
from __future__ import annotations

import argparse
import io
import sys
from pathlib import Path
from typing import Any

try:
    import py7zr
    from py7zr.exceptions import PasswordRequired
except Exception as exc:  # pragma: no cover - exercised in packaged runtime
    py7zr = None
    PasswordRequired = Exception
    PY7ZR_IMPORT_ERROR: Exception | None = exc
else:
    PY7ZR_IMPORT_ERROR = None


SEVEN_ZIP_MAGIC = b"7z\xbc\xaf\x27\x1c"
SEVEN_ZIP_AES = b"\x06\xf1\x07\x01"
SEVEN_ZIP_LZMA1 = b"\x03\x01\x01"
SEVEN_ZIP_LZMA2 = b"\x21"
SEVEN_ZIP_BZIP2 = b"\x04\x02\x02"
SEVEN_ZIP_DEFLATE = b"\x04\x01\x08"
SEVEN_ZIP_COPY = b"\x00"
SEVEN_ZIP_BCJ = b"\x03\x03\x01\x03"
SEVEN_ZIP_BCJ2 = b"\x03\x03\x01\x1b"
SEVEN_ZIP_PPC = b"\x03\x03\x02\x05"
SEVEN_ZIP_IA64 = b"\x03\x03\x04\x01"
SEVEN_ZIP_ARM = b"\x03\x03\x05\x01"
SEVEN_ZIP_ARMT = b"\x03\x03\x07\x01"
SEVEN_ZIP_SPARC = b"\x03\x03\x08\x05"
SEVEN_ZIP_DELTA = b"\x03"

SEVEN_ZIP_UNCOMPRESSED = 0
SEVEN_ZIP_LZMA1_COMPRESSED = 1
SEVEN_ZIP_LZMA2_COMPRESSED = 2
SEVEN_ZIP_BZIP2_COMPRESSED = 6
SEVEN_ZIP_DEFLATE_COMPRESSED = 7
SEVEN_ZIP_BCJ_PREPROCESSED = 1
SEVEN_ZIP_BCJ2_PREPROCESSED = 2
SEVEN_ZIP_PPC_PREPROCESSED = 3
SEVEN_ZIP_IA64_PREPROCESSED = 4
SEVEN_ZIP_ARM_PREPROCESSED = 5
SEVEN_ZIP_ARMT_PREPROCESSED = 6
SEVEN_ZIP_SPARC_PREPROCESSED = 7
SEVEN_ZIP_DELTA_PREPROCESSED = 8


class SevenZipFormatError(ValueError):
    pass


def _require_py7zr() -> None:
    if py7zr is None:
        raise RuntimeError(f"缺少 py7zr 依赖，请先安装 requirements.txt：{PY7ZR_IMPORT_ERROR}")


def _basename(path: Path) -> str:
    return path.name


def _payload_from_file(path: Path) -> tuple[bytes, int]:
    data = path.read_bytes()
    offset = data.find(SEVEN_ZIP_MAGIC)
    if offset < 0:
        raise SevenZipFormatError("没有找到 7z 文件头或 7z SFX 载荷。")
    return data[offset:], offset


def _decode_aes_properties(properties: bytes) -> tuple[int, bytes, int, bytes, int]:
    if not properties:
        raise SevenZipFormatError("7z AES coder 缺少属性。")

    first = properties[0]
    number_cycles_power = first & 0x3F
    if (first & 0xC0) == 0:
        return 0, b"", 16, b"\x00" * 16, number_cycles_power

    if len(properties) < 2:
        raise SevenZipFormatError("7z AES coder 属性被截断。")

    second = properties[1]
    salt_len = ((first >> 7) & 1) + (second >> 4)
    iv_len = ((first >> 6) & 1) + (second & 0x0F)
    offset = 2
    salt = properties[offset : offset + salt_len]
    offset += salt_len
    iv = properties[offset : offset + iv_len]
    if len(salt) != salt_len or len(iv) != iv_len:
        raise SevenZipFormatError("7z AES salt/iv 属性被截断。")
    return salt_len, salt, iv_len, (iv + b"\x00" * 16)[:16], number_cycles_power


def _coder_attribute(coder: dict[str, Any]) -> tuple[int, bool, str] | None:
    method = coder.get("method")
    properties = coder.get("properties") or b""

    if method == SEVEN_ZIP_COPY:
        return None
    if method == SEVEN_ZIP_LZMA1:
        return SEVEN_ZIP_LZMA1_COMPRESSED, False, properties.hex()
    if method == SEVEN_ZIP_LZMA2:
        return SEVEN_ZIP_LZMA2_COMPRESSED, False, properties.hex()
    if method == SEVEN_ZIP_BZIP2:
        return SEVEN_ZIP_BZIP2_COMPRESSED, False, properties.hex()
    if method == SEVEN_ZIP_DEFLATE:
        return SEVEN_ZIP_DEFLATE_COMPRESSED, False, properties.hex()
    if method == SEVEN_ZIP_BCJ:
        return SEVEN_ZIP_BCJ_PREPROCESSED, True, properties.hex()
    if method == SEVEN_ZIP_BCJ2:
        return SEVEN_ZIP_BCJ2_PREPROCESSED, True, properties.hex()
    if method == SEVEN_ZIP_PPC:
        return SEVEN_ZIP_PPC_PREPROCESSED, True, properties.hex()
    if method == SEVEN_ZIP_IA64:
        return SEVEN_ZIP_IA64_PREPROCESSED, True, properties.hex()
    if method == SEVEN_ZIP_ARM:
        return SEVEN_ZIP_ARM_PREPROCESSED, True, properties.hex()
    if method == SEVEN_ZIP_ARMT:
        return SEVEN_ZIP_ARMT_PREPROCESSED, True, properties.hex()
    if method == SEVEN_ZIP_SPARC:
        return SEVEN_ZIP_SPARC_PREPROCESSED, True, properties.hex()
    if method == SEVEN_ZIP_DELTA:
        return SEVEN_ZIP_DELTA_PREPROCESSED, True, properties.hex()

    raise SevenZipFormatError(f"暂不支持的 7z coder：0x{method.hex() if isinstance(method, bytes) else method}")


def _hash_type_and_attributes(coders: list[dict[str, Any]], aes_index: int) -> tuple[int, str]:
    compression_type = SEVEN_ZIP_UNCOMPRESSED
    preprocessor_type = SEVEN_ZIP_UNCOMPRESSED
    compression_attrs = ""
    preprocessor_attrs = ""
    compression_count = 0
    preprocessor_count = 0
    codec_count = 0

    for coder in coders[aes_index + 1 :]:
        attribute = _coder_attribute(coder)
        if attribute is None:
            continue
        attr_type, is_preprocessor, attr = attribute
        if is_preprocessor:
            preprocessor_count += 1
            if preprocessor_count == 1:
                preprocessor_type = attr_type
                preprocessor_attrs = attr
            else:
                preprocessor_attrs += f",{(attr_type << 4) + codec_count}_{attr}"
        else:
            compression_count += 1
            if compression_count == 1:
                compression_type = attr_type
                if preprocessor_count == 0:
                    compression_attrs = attr
                else:
                    compression_attrs = f",{(attr_type << 4) + codec_count}_{attr}"
            else:
                compression_attrs += f",{(attr_type << 4) + codec_count}_{attr}"
        codec_count += 1

    combined_type = (preprocessor_type << 4) | compression_type
    attributes = compression_attrs
    if preprocessor_attrs:
        attributes = f"{attributes}${preprocessor_attrs}"
    return combined_type, attributes


def _stream_index_for_folder(folder: Any, fallback: int) -> int:
    packed_indices = getattr(folder, "packed_indices", None)
    if packed_indices:
        return int(packed_indices[0])
    return fallback


def _folder_files(archive: Any, folder: Any) -> list[Any]:
    return [item for item in archive.files if getattr(item, "folder", None) is folder]


def _first_file_digest(archive: Any, folder: Any, stream_index: int) -> tuple[int, int]:
    files = _folder_files(archive, folder)
    if files:
        crc = files[0].crc32
        crc_len = files[0].uncompressed
        if crc is not None and crc_len is not None:
            return int(crc), int(crc_len)

    substreams = archive.header.main_streams.substreamsinfo
    digests = getattr(substreams, "digests", None) or []
    unpack_sizes = getattr(substreams, "unpacksizes", None) or []
    if stream_index < len(digests):
        crc_len = int(unpack_sizes[stream_index]) if stream_index < len(unpack_sizes) else 0
        return int(digests[stream_index]), crc_len

    raise SevenZipFormatError("没有找到 7z 加密流的 CRC 信息。")


def _convert_archive(payload: bytes, source_path: Path) -> str | None:
    _require_py7zr()
    try:
        archive = py7zr.SevenZipFile(io.BytesIO(payload), "r")
    except PasswordRequired as exc:
        raise SevenZipFormatError("暂不支持加密文件名/加密头的 7z 文件，请先关闭 7z 的“加密文件名”选项重新生成样本。") from exc
    except Exception as exc:
        raise SevenZipFormatError(f"无法解析 7z 文件：{exc}") from exc

    with archive:
        streams = archive.header.main_streams
        if streams is None or streams.packinfo is None or streams.unpackinfo is None:
            return None
        packinfo = streams.packinfo
        folders = streams.unpackinfo.folders or []
        pack_sizes = list(getattr(packinfo, "packsizes", []) or [])
        pack_positions = list(getattr(packinfo, "packpositions", []) or [])
        pack_pos = int(getattr(packinfo, "packpos", 0) or 0)

        for folder_index, folder in enumerate(folders):
            coders = list(folder.coders)
            aes_index = next((index for index, coder in enumerate(coders) if coder.get("method") == SEVEN_ZIP_AES), -1)
            if aes_index < 0:
                continue

            stream_index = _stream_index_for_folder(folder, folder_index)
            if stream_index >= len(pack_sizes):
                continue

            aes_coder = coders[aes_index]
            salt_len, salt, iv_len, iv, cycles = _decode_aes_properties(aes_coder.get("properties") or b"")
            data_len = int(pack_sizes[stream_index])
            unpack_sizes = list(getattr(folder, "unpacksizes", []) or [])
            unpack_size = int(unpack_sizes[aes_index]) if aes_index < len(unpack_sizes) else data_len
            data_offset = 32 + pack_pos
            if stream_index < len(pack_positions):
                data_offset += int(pack_positions[stream_index])
            else:
                data_offset += sum(pack_sizes[:stream_index])
            data = payload[data_offset : data_offset + data_len]
            if len(data) != data_len:
                raise SevenZipFormatError("7z 加密数据被截断。")

            crc, crc_len = _first_file_digest(archive, folder, stream_index)
            hash_type, attributes = _hash_type_and_attributes(coders, aes_index)
            hash_value = (
                f"{_basename(source_path)}:$7z${hash_type}${cycles}${salt_len}${salt.hex()}"
                f"${iv_len}${iv.hex()}${crc}${data_len}${unpack_size}${data.hex()}"
            )
            if hash_type != SEVEN_ZIP_UNCOMPRESSED:
                hash_value += f"${crc_len}${attributes}"
            return hash_value

    return None


def convert_7z(path: str | Path) -> list[str]:
    source_path = Path(path)
    payload, _payload_offset = _payload_from_file(source_path)
    line = _convert_archive(payload, source_path)
    return [line] if line else []


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Convert encrypted 7z files to John/hashcat hashes.")
    parser.add_argument("seven_zip_files", nargs="+")
    args = parser.parse_args(argv)

    status = 0
    for archive_path in args.seven_zip_files:
        try:
            lines = convert_7z(archive_path)
            if not lines:
                print(f"! {archive_path}: 没有找到可转换的 7z AES 加密数据。", file=sys.stderr)
                status = 1
            for line in lines:
                print(line)
        except Exception as exc:
            print(f"! {archive_path}: {exc}", file=sys.stderr)
            status = 1
    return status


if __name__ == "__main__":
    raise SystemExit(main())
