#!/usr/bin/env python3
"""Detect likely Hashcat modes for hashes extracted by John Jumbo."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any


CATALOG_PATH = Path(__file__).with_name("john_hashcat_catalog.json")
PLACEHOLDER_MARKERS = {"hashcat-output-option"}


def load_catalog(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def marker_candidates(catalog: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    candidates: list[tuple[str, dict[str, Any]]] = []
    for fmt in catalog.get("formats", []):
        for marker in fmt.get("markers", []):
            if marker and marker not in PLACEHOLDER_MARKERS:
                candidates.append((marker, fmt))
    candidates.sort(key=lambda item: len(item[0]), reverse=True)
    return candidates


def find_matches(line: str, catalog: dict[str, Any]) -> list[dict[str, Any]]:
    raw = line.strip().lstrip("\ufeff")
    matches: list[dict[str, Any]] = []

    for marker, fmt in marker_candidates(catalog):
        index = raw.find(marker)
        if index < 0:
            continue

        normalized = raw[index:].strip()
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

    if fmt_id == "iwork":
        return pick_modes(by_mode, ["23300"])

    if fmt_id == "keepass":
        return pick_modes(by_mode, ["13400"])

    if len(modes) == 1:
        return modes

    return []


def pick_modes(by_mode: dict[str, dict[str, Any]], mode_numbers: list[str]) -> list[dict[str, Any]]:
    return [by_mode[number] for number in mode_numbers if number in by_mode]


def iter_input_lines(args: argparse.Namespace) -> list[str]:
    lines: list[str] = []

    if args.file:
        with Path(args.file).open("r", encoding="utf-8-sig", errors="replace") as handle:
            lines.extend(handle.readlines())

    if args.hash:
        lines.append(" ".join(args.hash))

    if not lines and not sys.stdin.isatty():
        lines.extend(sys.stdin.readlines())

    return [line.strip() for line in lines if line.strip()]


def as_json_result(line: str, matches: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "input": line,
        "matches": [
            {
                "id": item["format"].get("id"),
                "name": item["format"].get("name"),
                "category": item["format"].get("category"),
                "status": item["format"].get("status"),
                "marker": item["marker"],
                "source_prefix": item["source_prefix"],
                "normalized_hash": item["normalized_hash"],
                "mode_selection": item["format"].get("mode_selection"),
                "recommended_modes": item["recommended_modes"],
                "candidate_modes": item["format"].get("hashcat_modes", []),
            }
            for item in matches
        ],
    }


def print_human_result(line: str, matches: list[dict[str, Any]]) -> None:
    print(f"Input: {line}")

    if not matches:
        print("Matched: unknown")
        print("Tip: confirm the line still contains the John marker, such as $office$, $pdf$, $7z$, $rar5$, $keepass$.")
        print()
        return

    for number, item in enumerate(matches, start=1):
        fmt = item["format"]
        modes = fmt.get("hashcat_modes", [])
        recommended = item["recommended_modes"]

        print(f"Match #{number}: {fmt.get('id')} - {fmt.get('name')}")
        print(f"  category: {fmt.get('category')}")
        print(f"  status: {fmt.get('status')}")
        print(f"  marker: {item['marker']}")
        print(f"  mode_selection: {fmt.get('mode_selection')}")

        if item["source_prefix"]:
            print(f"  stripped_source_prefix: {item['source_prefix']}")
            print(f"  normalized_hash: {item['normalized_hash']}")

        if recommended:
            print("  recommended:")
            for mode in recommended:
                print(f"    -m {mode.get('mode')}: {mode.get('name')}")
        else:
            print("  recommended: choose from candidates using the version/subformat fields")

        print("  candidates:")
        for mode in modes:
            prefix = "*" if mode in recommended else "-"
            print(f"    {prefix} -m {mode.get('mode')}: {mode.get('name')}")

        print()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Detect likely Hashcat -m modes for John Jumbo extractor output."
    )
    parser.add_argument("hash", nargs="*", help="Hash line, optionally with John source prefix.")
    parser.add_argument("-f", "--file", help="Read one or more hash lines from a file.")
    parser.add_argument("--catalog", default=str(CATALOG_PATH), help="Path to john_hashcat_catalog.json.")
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON output.")
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    catalog = load_catalog(Path(args.catalog))
    lines = iter_input_lines(args)

    if not lines:
        parser.print_help(sys.stderr)
        return 2

    results = []
    for line in lines:
        matches = find_matches(line, catalog)
        if args.json:
            results.append(as_json_result(line, matches))
        else:
            print_human_result(line, matches)

    if args.json:
        print(json.dumps(results, ensure_ascii=False, indent=2))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
