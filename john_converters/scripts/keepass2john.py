#!/usr/bin/env python3
from __future__ import annotations

import argparse
import base64
import hashlib
import re
import sys
from pathlib import Path


FILE_SIGNATURE_OLD1 = 0x9AA2D903
FILE_SIGNATURE_OLD2 = 0xB54BFB65
FILE_SIGNATURE_1 = 0x9AA2D903
FILE_SIGNATURE_2 = 0xB54BFB67
FILE_SIGNATURE_PRERELEASE_1 = 0x9AA2D903
FILE_SIGNATURE_PRERELEASE_2 = 0xB54BFB66
FILE_VERSION_CRITICAL_MASK = 0xFFFF0000
FILE_VERSION_3_1 = 0x00030001
FILE_VERSION_4_0 = 0x00040000
FILE_VERSION_4_1 = 0x00040001

END_OF_HEADER = 0
COMMENT = 1
CIPHER_ID = 2
MASTER_SEED = 4
TRANSFORM_SEED = 5
TRANSFORM_ROUNDS = 6
ENCRYPTION_IV = 7
STREAM_START_BYTES = 9
KDF_PARAMETERS = 11

AES_CIPHER_ID_PREFIX = bytes.fromhex("31c1f2e6")
TWOFISH_CIPHER_ID_PREFIX = bytes.fromhex("ad68f29f")
CHACHA20_CIPHER_ID_PREFIX = bytes.fromhex("d6038a2b")


class KeepassFormatError(ValueError):
    pass


def _u32(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset : offset + 4], "little")


def _u16(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset : offset + 2], "little")


def _u64(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset : offset + 8], "little")


def _bytes_to_int(data: bytes) -> int:
    return int.from_bytes(data, "little") if data else 0


def _johnswap32(value: int) -> int:
    return int.from_bytes(value.to_bytes(4, "little"), "big")


def _strip_name(path: str | Path) -> str:
    suffixes = {".kdb", ".kdbx"}
    input_path = Path(path)
    return input_path.stem if input_path.suffix.lower() in suffixes else input_path.name


def _keyfile_hex(keyfile_path: str | Path) -> str:
    data = Path(keyfile_path).read_bytes()

    if data.startswith(b"<?xml"):
        text = data.decode("utf-8", errors="ignore")
        if "<Version>1.0" in text:
            match = re.search(r"<Data>\s*([A-Za-z0-9+/=\s]+?)\s*</Data>", text, re.S)
            if not match:
                raise KeepassFormatError("Broken keyfile, can't find 32 bytes worth of Base64 for the key")
            return base64.b64decode(match.group(1), validate=False).hex()
        if "<Version>2.0" in text:
            match = re.search(r"<Data[^>]*>\s*([0-9A-Fa-f\s]+?)\s*</Data>", text, re.S)
            if not match:
                raise KeepassFormatError("Broken keyfile, can't find 32 bytes worth of hex for the key")
            hex_text = "".join(ch for ch in match.group(1) if ch in "0123456789abcdefABCDEF")
            if len(hex_text) != 64:
                raise KeepassFormatError("Broken keyfile, can't find 32 bytes worth of hex for the key")
            return hex_text.lower()

    if len(data) == 32:
        return data.hex()

    if len(data) == 64 and all(chr(byte) in "0123456789abcdefABCDEF" for byte in data):
        return data.decode("ascii").lower()

    return hashlib.sha256(data).hexdigest()


def _parse_old_database(data: bytes, source_name: str, keyfile_path: str | Path | None = None) -> str:
    if len(data) < 124:
        raise KeepassFormatError("file is too short for KeePass 1.x")

    enc_flag = _u32(data, 8)
    version = _u32(data, 12)
    final_randomseed = data[16:32]
    enc_iv = data[32:48]
    contents_hash = data[56:88]
    transf_randomseed = data[88:120]
    key_transf_rounds = _u32(data, 120)

    if (version & FILE_VERSION_CRITICAL_MASK) != (FILE_VERSION_3_1 & FILE_VERSION_CRITICAL_MASK):
        raise KeepassFormatError(f"unsupported KeePass 1.x file version {version}")

    if enc_flag & 2:
        algorithm = 0
    elif enc_flag & 8:
        algorithm = 1
    else:
        raise KeepassFormatError(f"unsupported KeePass 1.x encryption flag {enc_flag}")

    payload = data[124:]
    parts = [
        f"{source_name}:$keepass$*1*{key_transf_rounds}*{algorithm}",
        final_randomseed.hex(),
        transf_randomseed.hex(),
        enc_iv.hex(),
        contents_hash.hex(),
        "1",
        str(len(payload)),
        payload.hex(),
    ]
    if keyfile_path:
        parts.extend(["1", "64", _keyfile_hex(keyfile_path)])
    return "*".join(parts)


def _parse_variant_dictionary(raw: bytes) -> dict[str, object]:
    if len(raw) < 3:
        raise KeepassFormatError("KDF parameters are truncated")

    version = _u16(raw, 0)
    if version >> 8 != 1:
        raise KeepassFormatError(f"unsupported VariantDictionary version {version:04x}")

    result: dict[str, object] = {}
    offset = 2
    while offset < len(raw):
        value_type = raw[offset]
        offset += 1
        if value_type == 0:
            break
        if offset + 8 > len(raw):
            raise KeepassFormatError("KDF parameters are truncated")
        key_len = _u32(raw, offset)
        offset += 4
        key = raw[offset : offset + key_len].decode("utf-8", errors="replace")
        offset += key_len
        value_len = _u32(raw, offset)
        offset += 4
        value = raw[offset : offset + value_len]
        offset += value_len

        if value_type == 0x04:
            result[key] = _bytes_to_int(value)
        elif value_type == 0x05:
            result[key] = _bytes_to_int(value)
        elif value_type == 0x42:
            result[key] = value
        else:
            result[key] = value
    return result


def _detect_algorithm(cipher_id: bytes) -> int:
    if cipher_id.startswith(AES_CIPHER_ID_PREFIX):
        return 0
    if cipher_id.startswith(TWOFISH_CIPHER_ID_PREFIX):
        return 1
    if cipher_id.startswith(CHACHA20_CIPHER_ID_PREFIX):
        return 2
    raise KeepassFormatError("unsupported KeePass cipher")


def _parse_modern_database(data: bytes, source_name: str, keyfile_path: str | Path | None = None) -> str:
    if len(data) < 12:
        raise KeepassFormatError("file is too short for KeePass")

    version = _u32(data, 8)
    if (version & FILE_VERSION_CRITICAL_MASK) > (FILE_VERSION_4_1 & FILE_VERSION_CRITICAL_MASK):
        raise KeepassFormatError(f"unsupported KeePass file version {version:08x}")

    offset = 12
    transform_rounds = 0
    master_seed = b""
    transform_seed = b""
    initialization_vectors = b""
    expected_start_bytes = b""
    algorithm = 0
    kdf_uuid = 0
    argon2_m = 0
    argon2_v = 0
    argon2_p = 0

    while True:
        if offset >= len(data):
            raise KeepassFormatError("unexpected end of KeePass header")
        field_id = data[offset]
        offset += 1
        size = _u16(data, offset) if version < FILE_VERSION_4_0 else _u32(data, offset)
        offset += 2 if version < FILE_VERSION_4_0 else 4
        if offset + size > len(data):
            raise KeepassFormatError("header field exceeds file size")
        value = data[offset : offset + size]
        offset += size

        if field_id == END_OF_HEADER:
            break
        if field_id == MASTER_SEED:
            master_seed = value
        elif field_id == TRANSFORM_SEED:
            transform_seed = value
        elif field_id == TRANSFORM_ROUNDS:
            transform_rounds = _bytes_to_int(value)
        elif field_id == ENCRYPTION_IV:
            initialization_vectors = value
        elif field_id == STREAM_START_BYTES:
            expected_start_bytes = value
        elif field_id == CIPHER_ID:
            algorithm = _detect_algorithm(value)
        elif field_id == KDF_PARAMETERS:
            params = _parse_variant_dictionary(value)
            if "R" in params:
                transform_rounds = int(params["R"])
            if "I" in params:
                transform_rounds = int(params["I"])
            if "M" in params:
                argon2_m = int(params["M"])
            if "V" in params:
                argon2_v = int(params["V"])
            if "P" in params:
                argon2_p = int(params["P"])
            if "S" in params:
                transform_seed = bytes(params["S"])
            if "$UUID" in params:
                uuid_bytes = bytes(params["$UUID"])
                if len(uuid_bytes) >= 4:
                    kdf_uuid = _johnswap32(_bytes_to_int(uuid_bytes[:4]))

    if transform_rounds == 0:
        raise KeepassFormatError("transformRounds can't be 0")

    kdbx_ver = version >> 16
    if kdbx_ver < 4:
        if not master_seed or not transform_seed or not initialization_vectors or not expected_start_bytes:
            raise KeepassFormatError("missing KeePass 2.x header fields")
        encrypted_start = data[offset : offset + 32]
        if len(encrypted_start) != 32:
            raise KeepassFormatError("error reading encrypted data")
        parts = [
            f"{source_name}:$keepass$*2*{transform_rounds}*{algorithm}",
            master_seed.hex(),
            transform_seed.hex(),
            initialization_vectors.hex(),
            expected_start_bytes.hex(),
            encrypted_start.hex(),
        ]
    else:
        header = data[:offset]
        header_hash = data[offset : offset + 32]
        header_hmac = data[offset + 32 : offset + 64]
        if len(header_hash) != 32:
            raise KeepassFormatError("error reading header hash")
        if len(header_hmac) != 32:
            raise KeepassFormatError("error reading header HMAC")
        calc_hash = hashlib.sha256(header).digest()
        if calc_hash != header_hash:
            pass
        parts = [
            f"{source_name}:$keepass$*{kdbx_ver}*{transform_rounds}*{kdf_uuid:08x}*{argon2_m}*{argon2_v}*{argon2_p}",
            master_seed.hex(),
            transform_seed.hex(),
            header.hex(),
            header_hmac.hex(),
        ]

    if keyfile_path:
        parts.extend(["1", "64", _keyfile_hex(keyfile_path)])
    return "*".join(parts)


def convert_keepass_bytes(data: bytes, filename: str, keyfile_path: str | Path | None = None) -> list[str]:
    if len(data) < 8:
        raise KeepassFormatError("file is too short")

    source_name = _strip_name(filename)
    sig1 = _u32(data, 0)
    sig2 = _u32(data, 4)
    if sig1 == FILE_SIGNATURE_OLD1 and sig2 == FILE_SIGNATURE_OLD2:
        return [_parse_old_database(data, source_name, keyfile_path)]
    if (sig1, sig2) in {
        (FILE_SIGNATURE_1, FILE_SIGNATURE_2),
        (FILE_SIGNATURE_PRERELEASE_1, FILE_SIGNATURE_PRERELEASE_2),
    }:
        return [_parse_modern_database(data, source_name, keyfile_path)]
    raise KeepassFormatError("unknown format: file signature invalid")


def convert_keepass_file(path: str | Path, keyfile_path: str | Path | None = None) -> list[str]:
    input_path = Path(path)
    return convert_keepass_bytes(input_path.read_bytes(), input_path.name, keyfile_path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Convert KeePass databases to John $keepass$ lines.")
    parser.add_argument("-k", "--keyfile", help="optional KeePass keyfile")
    parser.add_argument("files", nargs="+", help="KeePass database files")
    args = parser.parse_args(argv)

    ok = True
    for file_name in args.files:
        try:
            for line in convert_keepass_file(file_name, args.keyfile):
                print(line)
        except Exception as exc:
            ok = False
            print(f"{file_name}: {exc}", file=sys.stderr)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
