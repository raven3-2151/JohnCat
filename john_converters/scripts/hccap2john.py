#!/usr/bin/env python3
from __future__ import annotations

import argparse
import base64
import struct
import sys
from pathlib import Path


HCCAP_SIZE = 392
HCCAPX_SIZE = 393
HCCAPX_MAGIC = b"HCPX"
JTR_B64_TRANS = bytes.maketrans(
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
    b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
)


def _c_string(raw: bytes) -> str:
    return raw.split(b"\0", 1)[0].decode("latin-1", errors="ignore")


def _jtr_base64(raw: bytes) -> str:
    return base64.b64encode(raw).translate(JTR_B64_TRANS).rstrip(b"=").decode("ascii")


def _format_hccap(raw: bytes, filename: str) -> str:
    if len(raw) != HCCAP_SIZE:
        raise ValueError(f"hccap record must be {HCCAP_SIZE} bytes")

    essid, mac_ap, mac_sta, _nonce_sta, _nonce_ap, _eapol, _eapol_size, keyver, _keymic = struct.unpack(
        "<36s6s6s32s32s256sII16s", raw
    )
    essid_text = _c_string(essid)
    ap_hex = mac_ap.hex()
    sta_hex = mac_sta.hex()
    keyver_text = "WPA" if keyver <= 1 else f"WPA{keyver}"
    encoded = _jtr_base64(raw[36:])
    return f"{essid_text}:$WPAPSK${essid_text}#{encoded}:{sta_hex}:{ap_hex}:{ap_hex}::{keyver_text}:{filename}"


def _hccapx_to_hccap(raw: bytes) -> bytes:
    if len(raw) != HCCAPX_SIZE:
        raise ValueError(f"hccapx record must be {HCCAPX_SIZE} bytes")

    (
        _signature,
        _version,
        _message_pair,
        essid_len,
        essid,
        keyver,
        keymic,
        mac_ap,
        nonce_ap,
        mac_sta,
        nonce_sta,
        eapol_len,
        eapol,
    ) = struct.unpack("<IIBB32sB16s6s32s6s32sH256s", raw)

    essid = essid[: min(essid_len, 32)]
    eapol_size = min(eapol_len, 256)
    return struct.pack(
        "<36s6s6s32s32s256sII16s",
        essid,
        mac_ap,
        mac_sta,
        nonce_sta,
        nonce_ap,
        eapol[:eapol_size],
        eapol_size,
        keyver,
        keymic,
    )


def convert_hccap_bytes(data: bytes, filename: str) -> list[str]:
    lines: list[str] = []
    if data.startswith(HCCAPX_MAGIC) and len(data) % HCCAPX_SIZE == 0:
        for offset in range(0, len(data), HCCAPX_SIZE):
            lines.append(_format_hccap(_hccapx_to_hccap(data[offset : offset + HCCAPX_SIZE]), filename))
        return lines

    if len(data) % HCCAP_SIZE == 0:
        for offset in range(0, len(data), HCCAP_SIZE):
            lines.append(_format_hccap(data[offset : offset + HCCAP_SIZE], filename))
        return lines

    suffix = " (hccapx magic found)" if data.startswith(HCCAPX_MAGIC) else ""
    raise ValueError(f"file has wrong size{suffix}")


def convert_hccap_file(path: str | Path) -> list[str]:
    input_path = Path(path)
    return convert_hccap_bytes(input_path.read_bytes(), input_path.name)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Convert hccap/hccapx files to John $WPAPSK$ lines.")
    parser.add_argument("files", nargs="+", help="hccap or hccapx files")
    args = parser.parse_args(argv)

    ok = True
    for file_name in args.files:
        try:
            for line in convert_hccap_file(file_name):
                print(line)
        except Exception as exc:
            ok = False
            print(f"{file_name}: {exc}", file=sys.stderr)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
