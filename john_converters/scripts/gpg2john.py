#!/usr/bin/env python3
from __future__ import annotations

import argparse
import base64
import sys
from dataclasses import dataclass
from pathlib import Path


IV_LENGTHS = {
    0: 0,
    1: 8,
    2: 8,
    3: 8,
    4: 8,
    5: 8,
    6: 8,
    7: 16,
    8: 16,
    9: 16,
    10: 16,
    11: 16,
    12: 16,
    13: 16,
}

RSA_ALGORITHMS = {1, 2, 3}
ELGAMAL_ALGORITHMS = {16, 20}
DSA_ALGORITHMS = {17}
LOGIN_SUFFIXES = {".gpg", ".pgp", ".asc"}


class GpgFormatError(ValueError):
    pass


@dataclass
class S2KParameters:
    spec: int
    hash_algorithm: int
    count: int
    salt: bytes
    has_iv: bool


@dataclass
class ParserState:
    filename: str
    include_subkeys: bool = False
    gecos: str = ""
    pending_hash: str = ""
    sym_mode: str = ""
    sym_algorithm: int = 0
    sym_s2k: S2KParameters | None = None

    def flush_pending(self, output: list[str]) -> None:
        if not self.pending_hash:
            return

        if self.gecos:
            gecos = self.gecos
        else:
            gecos = fallback_login(self.filename)
        login = sanitize_login(gecos)
        output.append(f"{login}:{self.pending_hash}:::{gecos}::{Path(self.filename).name}")
        self.pending_hash = ""


def fallback_login(filename: str) -> str:
    path = Path(filename)
    name = path.name
    stem = path.stem
    if path.suffix.lower() in LOGIN_SUFFIXES:
        return stem
    return name


def sanitize_login(value: str) -> str:
    login = value
    if "(" in login:
        login = login.split("(", 1)[0]
    if "<" in login:
        login = login.rsplit("<", 1)[0]
    return login.replace(":", " ").rstrip() or "gpg"


def decode_ascii_armor(data: bytes) -> bytes:
    text = data.decode("utf-8", errors="replace")
    if "-----BEGIN PGP " not in text:
        return data

    blocks: list[bytes] = []
    in_block = False
    in_headers = False
    payload: list[str] = []

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line.startswith("-----BEGIN PGP "):
            in_block = True
            in_headers = True
            payload = []
            continue

        if not in_block:
            continue

        if line.startswith("-----END PGP "):
            if not payload:
                raise GpgFormatError("armored GPG block is empty")
            try:
                blocks.append(base64.b64decode("".join(payload), validate=False))
            except Exception as exc:
                raise GpgFormatError("invalid ASCII-armored GPG data") from exc
            in_block = False
            in_headers = False
            payload = []
            continue

        if in_headers:
            if not line:
                in_headers = False
                continue
            if ":" in line:
                continue
            in_headers = False

        if not line or line.startswith("="):
            continue
        payload.append(line)

    if in_block:
        raise GpgFormatError("truncated ASCII-armored GPG data")
    if not blocks:
        raise GpgFormatError("no ASCII-armored GPG payload found")
    return b"".join(blocks)


def parse_new_length(data: bytes, offset: int) -> tuple[int, int, bool]:
    if offset >= len(data):
        raise GpgFormatError("truncated OpenPGP packet length")

    first = data[offset]
    offset += 1
    if first < 192:
        return first, offset, False
    if first < 224:
        if offset >= len(data):
            raise GpgFormatError("truncated OpenPGP packet length")
        return ((first - 192) << 8) + data[offset] + 192, offset + 1, False
    if first == 255:
        if offset + 4 > len(data):
            raise GpgFormatError("truncated OpenPGP packet length")
        return int.from_bytes(data[offset : offset + 4], "big"), offset + 4, False
    return 1 << (first & 0x1F), offset, True


def read_new_packet_body(data: bytes, offset: int) -> tuple[bytes, int]:
    length, offset, partial = parse_new_length(data, offset)
    body = bytearray()

    while True:
        end = offset + length
        if end > len(data):
            raise GpgFormatError("OpenPGP packet exceeds file size")
        body.extend(data[offset:end])
        offset = end
        if not partial:
            return bytes(body), offset
        length, offset, partial = parse_new_length(data, offset)


def read_old_packet_body(data: bytes, offset: int, length_type: int) -> tuple[bytes, int]:
    if length_type == 0:
        if offset >= len(data):
            raise GpgFormatError("truncated OpenPGP packet length")
        length = data[offset]
        offset += 1
    elif length_type == 1:
        if offset + 2 > len(data):
            raise GpgFormatError("truncated OpenPGP packet length")
        length = int.from_bytes(data[offset : offset + 2], "big")
        offset += 2
    elif length_type == 2:
        if offset + 4 > len(data):
            raise GpgFormatError("truncated OpenPGP packet length")
        length = int.from_bytes(data[offset : offset + 4], "big")
        offset += 4
    else:
        return data[offset:], len(data)

    end = offset + length
    if end > len(data):
        raise GpgFormatError("OpenPGP packet exceeds file size")
    return data[offset:end], end


def iter_packets(data: bytes) -> list[tuple[int, bytes]]:
    packets: list[tuple[int, bytes]] = []
    offset = 0

    while offset < len(data):
        header = data[offset]
        offset += 1
        if not (header & 0x80):
            raise GpgFormatError("invalid OpenPGP packet header")

        if header & 0x40:
            tag = header & 0x3F
            body, offset = read_new_packet_body(data, offset)
        else:
            tag = (header >> 2) & 0x0F
            body, offset = read_old_packet_body(data, offset, header & 0x03)
        packets.append((tag, body))

    return packets


def read_mpi(data: bytes, offset: int) -> tuple[bytes, int, int]:
    if offset + 2 > len(data):
        raise GpgFormatError("truncated MPI")
    bits = int.from_bytes(data[offset : offset + 2], "big")
    offset += 2
    size = (bits + 7) // 8
    end = offset + size
    if end > len(data):
        raise GpgFormatError("truncated MPI")
    return data[offset:end], bits, end


def parse_s2k(data: bytes, offset: int) -> tuple[S2KParameters, int]:
    if offset >= len(data):
        raise GpgFormatError("missing string-to-key specifier")

    spec = data[offset]
    offset += 1
    hash_algorithm = 0
    count = 0
    salt = b"\x00" * 8
    has_iv = True

    if spec == 0:
        if offset >= len(data):
            raise GpgFormatError("truncated simple string-to-key block")
        hash_algorithm = data[offset]
        offset += 1
    elif spec == 1:
        if offset + 9 > len(data):
            raise GpgFormatError("truncated salted string-to-key block")
        hash_algorithm = data[offset]
        salt = data[offset + 1 : offset + 9]
        offset += 9
    elif spec == 3:
        if offset + 10 > len(data):
            raise GpgFormatError("truncated iterated string-to-key block")
        hash_algorithm = data[offset]
        salt = data[offset + 1 : offset + 9]
        coded_count = data[offset + 9]
        count = (16 + (coded_count & 15)) << ((coded_count >> 4) + 6)
        offset += 10
    elif spec == 101:
        if offset + 5 > len(data):
            raise GpgFormatError("truncated GNU string-to-key block")
        offset += 5
        has_iv = False
    else:
        raise GpgFormatError(f"unsupported GPG string-to-key specifier {spec}")

    return S2KParameters(spec, hash_algorithm, count, salt, has_iv), offset


def iv_length(cipher_algorithm: int) -> int:
    if cipher_algorithm not in IV_LENGTHS:
        raise GpgFormatError(f"unsupported GPG cipher algorithm {cipher_algorithm}")
    return IV_LENGTHS[cipher_algorithm]


def make_secret_key_hash(
    public_algorithm: int,
    encrypted: bytes,
    third_field_bits: int,
    s2k: S2KParameters,
    usage: int,
    cipher_algorithm: int,
    iv: bytes,
    extras: list[tuple[int, bytes]],
) -> str:
    line = (
        f"$gpg$*{public_algorithm}*{len(encrypted)}*{third_field_bits}*{encrypted.hex()}*"
        f"{s2k.spec}*{usage}*{s2k.hash_algorithm}*{cipher_algorithm}*{len(iv)}*{iv.hex()}*{s2k.count}*{s2k.salt.hex()}"
    )
    if extras:
        for bits, value in extras:
            line += f"*{(bits + 7) // 8}*{value.hex()}"
    return line


def handle_secret_key_packet(body: bytes, state: ParserState, is_subkey: bool) -> str | None:
    if is_subkey and not state.include_subkeys:
        return None
    if not body:
        raise GpgFormatError("empty secret key packet")

    offset = 0
    version = body[offset]
    offset += 1
    extras: list[tuple[int, bytes]] = []

    if version in {2, 3}:
        if offset + 7 > len(body):
            raise GpgFormatError("truncated version 2/3 secret key packet")
        offset += 4
        offset += 2
        public_algorithm = body[offset]
        offset += 1
        if public_algorithm not in RSA_ALGORITHMS:
            raise GpgFormatError(f"unsupported version 2/3 public key algorithm {public_algorithm}")
        n, n_bits, offset = read_mpi(body, offset)
        _e, _e_bits, offset = read_mpi(body, offset)
        third_field_bits = n_bits
    elif version == 4:
        if offset + 5 > len(body):
            raise GpgFormatError("truncated version 4 secret key packet")
        offset += 4
        public_algorithm = body[offset]
        offset += 1
        if public_algorithm in RSA_ALGORITHMS:
            n, n_bits, offset = read_mpi(body, offset)
            _e, _e_bits, offset = read_mpi(body, offset)
            third_field_bits = n_bits
        elif public_algorithm in ELGAMAL_ALGORITHMS:
            p, p_bits, offset = read_mpi(body, offset)
            g, g_bits, offset = read_mpi(body, offset)
            y, y_bits, offset = read_mpi(body, offset)
            third_field_bits = p_bits
            extras = [(p_bits, p), (g_bits, g), (y_bits, y)]
        elif public_algorithm in DSA_ALGORITHMS:
            p, p_bits, offset = read_mpi(body, offset)
            q, q_bits, offset = read_mpi(body, offset)
            g, g_bits, offset = read_mpi(body, offset)
            y, y_bits, offset = read_mpi(body, offset)
            third_field_bits = p_bits
            extras = [(p_bits, p), (q_bits, q), (g_bits, g), (y_bits, y)]
        else:
            raise GpgFormatError(f"unsupported version 4 public key algorithm {public_algorithm}")
    else:
        raise GpgFormatError(f"unsupported GPG secret key version {version}")

    if offset >= len(body):
        raise GpgFormatError("secret key packet is missing protection metadata")

    usage = body[offset]
    offset += 1
    if usage == 0:
        return None
    if usage not in {254, 255}:
        raise GpgFormatError(f"unsupported GPG secret key usage value {usage}")
    if offset >= len(body):
        raise GpgFormatError("secret key packet is missing cipher metadata")

    cipher_algorithm = body[offset]
    offset += 1
    s2k, offset = parse_s2k(body, offset)
    if not s2k.has_iv:
        raise GpgFormatError("GNU dummy string-to-key packets are not supported")

    iv_size = iv_length(cipher_algorithm)
    if offset + iv_size > len(body):
        raise GpgFormatError("secret key IV exceeds packet size")
    iv = body[offset : offset + iv_size]
    offset += iv_size
    encrypted = body[offset:]
    if not encrypted:
        raise GpgFormatError("secret key packet does not contain encrypted payload")

    if version in {2, 3}:
        extras = []
    elif usage == 255:
        if public_algorithm in RSA_ALGORITHMS:
            extras = [(third_field_bits, n)]
    else:
        extras = []

    return make_secret_key_hash(
        public_algorithm=public_algorithm,
        encrypted=encrypted,
        third_field_bits=third_field_bits,
        s2k=s2k,
        usage=usage,
        cipher_algorithm=cipher_algorithm,
        iv=iv,
        extras=extras,
    )


def handle_user_id_packet(body: bytes, state: ParserState, output: list[str]) -> None:
    state.gecos = body.decode("utf-8", errors="replace")
    state.flush_pending(output)


def handle_symmetric_session_packet(body: bytes, state: ParserState) -> None:
    if len(body) < 2:
        raise GpgFormatError("truncated symmetric-key encrypted session key packet")
    version = body[0]
    if version != 4:
        raise GpgFormatError(f"unsupported symmetric session packet version {version}")

    state.sym_algorithm = body[1]
    state.sym_s2k, _offset = parse_s2k(body, 2)
    state.sym_mode = "sym"


def handle_symmetric_data_packet(body: bytes, state: ParserState, packet_tag: int) -> str | None:
    if state.sym_mode != "sym" or state.sym_s2k is None:
        return None

    usage = packet_tag
    ciphertext = body
    if packet_tag == 18:
        if not body:
            raise GpgFormatError("truncated MDC-protected encrypted data packet")
        version = body[0]
        if version != 1:
            raise GpgFormatError(f"unsupported MDC packet version {version}")
        ciphertext = body[1:]

    line = (
        f"$gpg$*0*{len(ciphertext)}*{ciphertext.hex()}*{state.sym_s2k.spec}*{usage}*"
        f"{state.sym_s2k.hash_algorithm}*{state.sym_algorithm}*{state.sym_s2k.count}*{state.sym_s2k.salt.hex()}"
    )
    state.sym_mode = ""
    state.sym_algorithm = 0
    state.sym_s2k = None
    return line


def convert_gpg_bytes(data: bytes, filename: str, include_subkeys: bool = False) -> list[str]:
    packets = iter_packets(decode_ascii_armor(data))
    state = ParserState(filename=filename, include_subkeys=include_subkeys)
    output: list[str] = []
    last_error: Exception | None = None

    for tag, body in packets:
        try:
            if tag == 3:
                handle_symmetric_session_packet(body, state)
            elif tag == 5:
                line = handle_secret_key_packet(body, state, is_subkey=False)
                if line:
                    state.flush_pending(output)
                    state.pending_hash = line
            elif tag == 7:
                line = handle_secret_key_packet(body, state, is_subkey=True)
                if line:
                    state.flush_pending(output)
                    state.pending_hash = line
            elif tag == 9:
                line = handle_symmetric_data_packet(body, state, 9)
                if line:
                    output.append(line)
            elif tag == 13:
                handle_user_id_packet(body, state, output)
            elif tag == 18:
                line = handle_symmetric_data_packet(body, state, 18)
                if line:
                    output.append(line)
        except Exception as exc:
            last_error = exc

    state.flush_pending(output)
    if output:
        return output
    if last_error:
        raise last_error
    raise GpgFormatError("no supported GPG hashes found")


def convert_gpg_file(path: str | Path, include_subkeys: bool = False) -> list[str]:
    input_path = Path(path)
    return convert_gpg_bytes(input_path.read_bytes(), input_path.name, include_subkeys=include_subkeys)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Convert GPG secret keys or symmetric message files to John $gpg$ lines.")
    parser.add_argument("-S", "--subkeys", action="store_true", help="include secret subkeys in the output")
    parser.add_argument("files", nargs="+", help="GPG files")
    args = parser.parse_args(argv)

    ok = True
    for file_name in args.files:
        try:
            for line in convert_gpg_file(file_name, include_subkeys=args.subkeys):
                print(line)
        except Exception as exc:
            ok = False
            print(f"{file_name}: {exc}", file=sys.stderr)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
