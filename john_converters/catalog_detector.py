from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any


CATALOG_PATH = Path(__file__).resolve().parent / "catalog" / "john_hashcat_catalog.json"
PLACEHOLDER_MARKERS = {"hashcat-output-option"}


@lru_cache(maxsize=1)
def load_catalog() -> dict[str, Any]:
    with CATALOG_PATH.open("r", encoding="utf-8-sig") as handle:
        return json.load(handle)


def marker_candidates() -> list[tuple[str, dict[str, Any]]]:
    candidates: list[tuple[str, dict[str, Any]]] = []
    for fmt in load_catalog().get("formats", []):
        for marker in fmt.get("markers", []):
            if marker and marker not in PLACEHOLDER_MARKERS:
                candidates.append((marker, fmt))
    candidates.sort(key=lambda item: len(item[0]), reverse=True)
    return candidates


def pick_modes(by_mode: dict[str, dict[str, Any]], mode_numbers: list[str]) -> list[dict[str, Any]]:
    return [by_mode[number] for number in mode_numbers if number in by_mode]


def recommend_modes(fmt: dict[str, Any], normalized_hash: str) -> list[dict[str, Any]]:
    modes = fmt.get("hashcat_modes", [])
    by_mode = {str(mode.get("mode")): mode for mode in modes}
    fmt_id = fmt.get("id")

    if fmt_id == "office":
        if normalized_hash.startswith("$office$2016$"):
            return pick_modes(by_mode, ["25300"])

        modern = re.match(r"^\$office\$\*(2007|2010|2013|2016)\*", normalized_hash)
        if modern:
            year = modern.group(1)
            if year == "2007":
                return pick_modes(by_mode, ["9400"])
            if year == "2010":
                return pick_modes(by_mode, ["9500"])
            return pick_modes(by_mode, ["9600"])

        legacy = re.match(r"^\$oldoffice\$(\d+)\*", normalized_hash)
        if legacy:
            oldoffice_type = legacy.group(1)
            if oldoffice_type in {"0", "1"}:
                return pick_modes(by_mode, ["9700"])
            if oldoffice_type in {"3", "4"}:
                return pick_modes(by_mode, ["9800"])

    if fmt_id == "7zip":
        return pick_modes(by_mode, ["11600"])

    if fmt_id == "zip":
        if normalized_hash.startswith("$zip2$"):
            return pick_modes(by_mode, ["13600"])

        if normalized_hash.startswith("$zip3$"):
            match = re.match(r"^\$zip3\$\*0\*1\*(128|192|256)\*", normalized_hash)
            if match:
                return pick_modes(by_mode, [{"128": "23001", "192": "23002", "256": "23003"}[match.group(1)]])

        pkzip = re.match(r"^\$pkzip\$([0-9a-fA-F]+)\*([0-9a-fA-F]+)\*(.*)\$/pkzip\$", normalized_hash)
        if pkzip:
            count = int(pkzip.group(1), 16)
            body = pkzip.group(3)
            if count > 1 and body.startswith("1*"):
                compression_methods = re.findall(r"(?:^|\*)1\*0\*([0-9a-fA-F]+)\*", body)
                unique_methods = {int(value, 16) for value in compression_methods}
                if len(unique_methods) > 1:
                    return pick_modes(by_mode, ["17225"])
                return pick_modes(by_mode, ["17220"])
            if body.startswith("2*"):
                parts = body.split("*")
                if len(parts) > 7:
                    method = int(parts[7], 16)
                    return pick_modes(by_mode, ["17210" if method == 0 else "17200"])
            return pick_modes(by_mode, ["17230"])

    if fmt_id == "iwork":
        return pick_modes(by_mode, ["23300"])

    if fmt_id == "keepass":
        return pick_modes(by_mode, ["13400"])

    if fmt_id == "rar":
        if normalized_hash.startswith("$rar5$"):
            return pick_modes(by_mode, ["13000"])

        if normalized_hash.startswith("$RAR3$*0*"):
            return pick_modes(by_mode, ["12500"])

        rar3_p = re.search(r"\*([0-9a-fA-F]{2}):1::", normalized_hash)
        if rar3_p:
            method = int(rar3_p.group(1), 16)
            return pick_modes(by_mode, ["23700" if method == 0x30 else "23800"])

    if len(modes) == 1:
        return modes

    return []


def normalize_john_hash(raw_hash: str) -> str:
    normalized = raw_hash.strip().split(":::", 1)[0]
    opening = re.match(r"^\$([^$*]+)\$", normalized)
    if not opening:
        return normalized

    closing = f"$/{opening.group(1)}$"
    closing_index = normalized.find(closing)
    if closing_index < 0:
        return normalized

    return normalized[:closing_index + len(closing)]


def find_matches(line: str) -> list[dict[str, Any]]:
    raw = line.strip().lstrip("\ufeff")
    matches: list[dict[str, Any]] = []

    for marker, fmt in marker_candidates():
        index = raw.find(marker)
        if index < 0:
            continue

        normalized = normalize_john_hash(raw[index:])
        source_prefix = raw[:index].rstrip(":") if index else ""
        matches.append(
            {
                "format": fmt,
                "marker": marker,
                "marker_index": index,
                "source_prefix": source_prefix,
                "normalized_hash": normalized,
                "recommended_modes": recommend_modes(fmt, normalized),
            }
        )

    matches.sort(key=lambda item: (item["marker_index"], -len(item["marker"])))
    if not matches:
        return []

    first_marker_index = matches[0]["marker_index"]
    return [item for item in matches if item["marker_index"] == first_marker_index]


def catalog_formats_summary() -> list[dict[str, Any]]:
    summary: list[dict[str, Any]] = []
    for fmt in load_catalog().get("formats", []):
        summary.append(
            {
                "id": fmt.get("id"),
                "name": fmt.get("name"),
                "category": fmt.get("category"),
                "inputs": fmt.get("inputs", []),
                "markers": fmt.get("markers", []),
                "status": fmt.get("status"),
                "hashcat_modes": fmt.get("hashcat_modes", []),
            }
        )
    return summary
