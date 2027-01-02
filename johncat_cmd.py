#!/usr/bin/env python3
from __future__ import annotations

import argparse
from johncat_cli_i18n import _t
import contextlib
import datetime
import importlib
import io
import os
import re
import runpy
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace

from john_converters.catalog_detector import catalog_formats_summary, find_matches
from john_converters.registry import JohnConverter, converter_for_path, office2john_script_path
from johncat_config import DEFAULT_CONFIG, load_config, resolve_app_path


HASH_TOKEN_RE = re.compile(r"(\$[A-Za-z0-9_./-]+(?:\$|\*)[^ \t\r\n\"']+)")
SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_WORDLIST = Path(DEFAULT_CONFIG["default_wordlist"])

SUPPORTED_MODES = (
    ("MS Office <= 2003 $0/$1, MD5 + RC4", 9700, "normal"),
    ("MS Office <= 2003 $0/$1, MD5 + RC4, collider #1", 9710, "collider1"),
    ("MS Office <= 2003 $0/$1, MD5 + RC4, collider #2", 9720, "collider2"),
    ("MS Office <= 2003 $3, SHA1 + RC4, collider #1", 9810, "collider1"),
    ("MS Office <= 2003 $3, SHA1 + RC4, collider #2", 9820, "collider2"),
    ("MS Office <= 2003 $3/$4, SHA1 + RC4", 9800, "normal"),
    ("MS Office 2007", 9400, "normal"),
    ("MS Office 2010", 9500, "normal"),
    ("MS Office 2013+", 9600, "normal"),
    ("MS Office 2016 - SheetProtection", 25300, "sheet-protection"),
)


@dataclass
class ParsedHash:
    value: str
    source: str | None = None
    raw_line: str | None = None
    raw_output: str | None = None
    format_id: str | None = None
    format_name: str | None = None
    status: str | None = None


@dataclass
class ModeInfo:
    mode: int
    description: str
    format_id: str | None = None
    format_name: str | None = None
    status: str | None = None
    candidates: list[dict[str, object]] | None = None


def parse_john_hash(text: str) -> ParsedHash:
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue

        matches = find_matches(stripped)
        if matches:
            item = matches[0]
            fmt = item["format"]
            normalized = item["normalized_hash"].split(":::", 1)[0]
            return ParsedHash(
                value=normalized,
                source=item["source_prefix"] or None,
                raw_line=stripped,
                raw_output=stripped,
                format_id=fmt.get("id"),
                format_name=fmt.get("name"),
                status=fmt.get("status"),
            )

        token = HASH_TOKEN_RE.search(stripped)
        if token:
            prefix = stripped[: token.start()]
            source = prefix[:-1] if prefix.endswith(":") else None
            return ParsedHash(
                value=token.group(1).split(":::", 1)[0],
                source=source,
                raw_line=stripped,
                raw_output=stripped,
            )

    raise ValueError(_t("err_no_marker"))


def parse_office_hash(text: str) -> ParsedHash:
    parsed = parse_john_hash(text)
    if parsed.format_id and parsed.format_id != "office":
        raise ValueError(_t("err_not_office").format(parsed.format_name or parsed.format_id))
    return parsed


def detect_office_mode(hash_value: str, variant: str = "normal") -> ModeInfo | None:
    if variant == "sheet-protection":
        return ModeInfo(25300, "MS Office 2016 - SheetProtection", "office", "Microsoft Office", "direct")

    oldoffice = re.match(r"^\$oldoffice\$(\d)\*", hash_value)
    if oldoffice:
        version = int(oldoffice.group(1))
        if variant == "normal":
            if version in (0, 1):
                return ModeInfo(9700, "Office 97-2003, MD5 + RC4, oldoffice$0/$1", "office", "Microsoft Office", "direct")
            if version in (3, 4):
                return ModeInfo(9800, "Office 97-2003, SHA1 + RC4, oldoffice$3/$4", "office", "Microsoft Office", "direct")
        elif variant == "collider1":
            if version in (0, 1):
                return ModeInfo(9710, "Office 97-2003, MD5 + RC4, collider #1", "office", "Microsoft Office", "direct")
            if version == 3:
                return ModeInfo(9810, "Office 97-2003, SHA1 + RC4, collider #1", "office", "Microsoft Office", "direct")
            raise ValueError(_t("err_collider1_oldoffice"))
        elif variant == "collider2":
            if version in (0, 1):
                return ModeInfo(9720, "Office 97-2003, MD5 + RC4, collider #2", "office", "Microsoft Office", "direct")
            if version == 3:
                return ModeInfo(9820, "Office 97-2003, SHA1 + RC4, collider #2", "office", "Microsoft Office", "direct")
            raise ValueError(_t("err_collider2_oldoffice"))
        raise ValueError(_t("err_oldoffice_version").format(version))

    if variant in {"collider1", "collider2"}:
        raise ValueError(_t("err_collider_oldoffice_only"))

    if re.match(r"^\$office\$2016\$\d+\$", hash_value):
        return ModeInfo(25300, "MS Office 2016 - SheetProtection", "office", "Microsoft Office", "direct")

    office = re.match(r"^\$office\$\*([^*]+)\*", hash_value)
    if office:
        version = office.group(1)
        if version == "2007":
            return ModeInfo(9400, "Office 2007", "office", "Microsoft Office", "direct")
        if version == "2010":
            return ModeInfo(9500, "Office 2010", "office", "Microsoft Office", "direct")
        if version in {"2013", "2016", "2019", "2021", "365"}:
            return ModeInfo(9600, "Office 2013/2016/2019/2021/365", "office", "Microsoft Office", "direct")
        raise ValueError(_t("err_office_version").format(version))

    return None


def detect_hashcat_mode(hash_value: str, variant: str = "normal") -> ModeInfo:
    office_mode = detect_office_mode(hash_value, variant)
    if office_mode:
        return office_mode

    matches = find_matches(hash_value)
    if not matches:
        raise ValueError(_t("err_hash_type"))

    item = matches[0]
    fmt = item["format"]
    recommended = item["recommended_modes"]
    candidates = fmt.get("hashcat_modes", [])
    selected = recommended[0] if len(recommended) == 1 else candidates[0] if len(candidates) == 1 else None
    if selected:
        return ModeInfo(
            int(selected["mode"]),
            str(selected["name"]),
            str(fmt.get("id") or ""),
            str(fmt.get("name") or ""),
            str(fmt.get("status") or ""),
            candidates,
        )

    candidate_text = ", ".join(f"-m {mode.get('mode')} {mode.get('name')}" for mode in candidates)
    raise ValueError(_t("err_subformat_select").format(fmt.get('name'), candidate_text))


def print_supported_modes() -> None:
    print("Supported JohnCat hashcat modes:")
    for name, mode, variant in SUPPORTED_MODES:
        print(f"  -m {mode:<5} {name}  [--variant {variant}]")
    print("\nCatalog formats:")
    for fmt in catalog_formats_summary():
        modes = ", ".join(str(mode.get("mode")) for mode in fmt.get("hashcat_modes", []))
        print(f"  {fmt.get('id'):<24} {fmt.get('name')}  [{modes}]")


def parsed_converter_output(output: str, input_file: Path) -> ParsedHash:
    parsed = parse_john_hash(output)
    parsed.raw_output = output.strip()
    if not parsed.source:
        parsed.source = str(input_file)
    return parsed


def run_office2john(office_file: Path, office2john: Path) -> ParsedHash:
    if getattr(sys, "frozen", False):
        output = run_bundled_office2john(office_file)
        return parsed_converter_output(output, office_file)

    if not office2john.exists():
        raise FileNotFoundError(_t("err_no_office2john").format(office2john))

    proc = subprocess.run(
        [sys.executable, str(office2john), str(office_file)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        env={**os.environ, "PYTHONIOENCODING": "utf-8"},
                creationflags=subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0,
    )

    output = "\n".join(part for part in (proc.stdout, proc.stderr) if part)
    try:
        return parsed_converter_output(output, office_file)
    except ValueError:
        if proc.returncode == 0:
            raise

    if proc.returncode != 0:
        missing_olefile = "olefile python module is missing" in output
        if missing_olefile:
            raise RuntimeError(_t("err_office2john_no_olefile"))
        raise RuntimeError(_t("err_office2john_failed").format(output.strip()))

    raise ValueError(_t("err_office2john_no_hash"))


def run_bundled_office2john(office_file: Path) -> str:
    stdout = io.StringIO()
    stderr = io.StringIO()

    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        office2john_module = importlib.import_module("john_converters.scripts.office2john")
        return_code = office2john_module.process_file(str(office_file))

    output = "\n".join(part for part in (stdout.getvalue(), stderr.getvalue()) if part)
    if return_code not in (0, None):
        try:
            parse_john_hash(output)
            return output
        except ValueError:
            pass

        missing_olefile = "olefile python module is missing" in output
        if missing_olefile:
            raise RuntimeError(_t("err_office2john_no_olefile"))
        raise RuntimeError(_t("err_office2john_failed").format(output.strip()))

    return output


def system_exit_status(exc: SystemExit) -> int:
    if exc.code is None:
        return 0
    if isinstance(exc.code, int):
        return exc.code
    return 1


def run_python_script_converter(input_file: Path, script_path: Path) -> ParsedHash:
    if not script_path.exists():
        raise FileNotFoundError(_t("err_no_converter_script").format(script_path))

    stdout = io.StringIO()
    stderr = io.StringIO()
    old_argv = sys.argv[:]
    old_path = sys.path[:]
    return_code = 0
    runtime_error: Exception | None = None

    try:
        sys.argv = [str(script_path), str(input_file)]
        sys.path.insert(0, str(script_path.parent))
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            try:
                runpy.run_path(str(script_path), run_name="__main__")
            except SystemExit as exc:
                return_code = system_exit_status(exc)
            except Exception as exc:
                runtime_error = exc
    finally:
        sys.argv = old_argv
        sys.path = old_path

    output = "\n".join(part for part in (stdout.getvalue(), stderr.getvalue()) if part)
    try:
        return parsed_converter_output(output, input_file)
    except ValueError:
        if runtime_error:
            detail = f"\n{output.strip()}" if output.strip() else ""
            raise RuntimeError(_t("err_script_failed").format(script_path.name, runtime_error, detail)) from runtime_error
        if return_code != 0:
            raise RuntimeError(_t("err_script_failed_rc").format(script_path.name, return_code, output.strip()))
        raise ValueError(_t("err_script_no_hash").format(script_path.name, output.strip()))


def run_preferred_python_converter(input_file: Path, converter: JohnConverter) -> ParsedHash:
    try:
        return run_python_script_converter(input_file, converter.script_path())
    except Exception as script_error:
        if converter.binary_name and converter.binary_path().exists():
            try:
                return run_executable_converter(input_file, converter.binary_path())
            except Exception:
                raise script_error
        raise


def run_executable_converter(input_file: Path, binary_path: Path) -> ParsedHash:
    if not binary_path.exists():
        raise FileNotFoundError(_t("err_no_converter_binary").format(binary_path))

    proc = subprocess.run(
        [str(binary_path), str(input_file)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        cwd=str(binary_path.parent),
                creationflags=subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0,
    )
    output = "\n".join(part for part in (proc.stdout, proc.stderr) if part)
    try:
        return parsed_converter_output(output, input_file)
    except ValueError:
        if proc.returncode != 0:
            raise RuntimeError(_t("err_binary_failed_rc").format(binary_path.name, proc.returncode, output.strip()))
        raise ValueError(_t("err_binary_no_hash").format(binary_path.name, output.strip()))


def converter_unavailable_message(converter: JohnConverter) -> str:
    if converter.runner == "perl-script":
        return (
            _t("conv_no_perl").format(converter.label, converter.script_name)
        )

    if converter.runner == "script-only":
        return (
            _t("conv_py_not_ready").format(converter.label, converter.script_name, converter.notes)
        )

    if converter.runner == "executable":
        source = f"john_converters/{converter.source_name}" if converter.source_name else "John Jumbo src"
        binary = f"john_converters/{converter.binary_name}" if converter.binary_name else "john_converters/bin/"
        return (
            _t("conv_src_only").format(converter.label, source, binary)
        )

    if converter.runner == "compiled-only":
        binary = f"john_converters/{converter.binary_name}" if converter.binary_name else "john_converters/bin/"
        return (
            _t("conv_binary_not_supported").format(converter.label, binary, converter.notes)
        )

    return _t("conv_registered_not_ready").format(converter.label, converter.status)


def run_converter_for_file(input_file: Path) -> ParsedHash:
    converter = converter_for_path(input_file)
    if not converter:
        raise ValueError(_t("err_no_converter_for_type").format(input_file.suffix or input_file.name))

    if converter.id == "office":
        return run_office2john(input_file, office2john_script_path())

    if converter.runner == "python-script":
        return run_preferred_python_converter(input_file, converter)

    if converter.runner == "executable" and converter.binary_path().exists():
        return run_executable_converter(input_file, converter.binary_path())

    raise RuntimeError(converter_unavailable_message(converter))


def escape_for_powershell_double_quotes(value: str) -> str:
    return value.replace("`", "``").replace("$", "`$").replace('"', '`"')


def quote_hash(hash_value: str, shell: str) -> str:
    if shell == "powershell":
        return f'"{escape_for_powershell_double_quotes(hash_value)}"'
    return f'"{hash_value}"'


def quote_argument(value: str, shell: str) -> str:
    if shell == "powershell":
        return f'"{escape_for_powershell_double_quotes(value)}"'
    return f'"{value}"'


def quote_executable(value: str, shell: str) -> str:
    if not value:
        return "hashcat"

    path_like = any(marker in value for marker in ("\\", "/", ":")) or " " in value
    if not path_like:
        return value

    if shell in {"powershell", "powershell-stop"}:
        return f"& {quote_argument(value, 'powershell')}"
    return quote_argument(value, shell)


def hashcat_command_from_path(value: str) -> str:
    if not value:
        return "hashcat"

    path = Path(value).expanduser()
    if path.suffix.lower() == ".exe":
        return str(path.resolve())

    hashcat_exe = path / "hashcat.exe"
    if hashcat_exe.exists():
        return str(hashcat_exe.resolve())

    return value


def absolute_path_text(value: str) -> str:
    if not value:
        return ""
    return str(resolve_app_path(value))




def batch_process_directory(folder: Path, out_dir: Path, recursive: bool = False) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    if recursive:
        files = [f for f in folder.rglob("*") if f.is_file()]
    else:
        files = [f for f in folder.iterdir() if f.is_file()]
    files = [f for f in files if not f.name.startswith(".") and not f.name.startswith("~")]
    files.sort()

    results: dict[int, list[tuple[str, str]]] = {}
    errors: list[tuple[str, str]] = []
    skipped: list[tuple[str, str]] = []
    total = len(files)

    for i, f in enumerate(files, 1):
        rel = str(f.relative_to(folder))
        try:
            parsed = run_converter_for_file(f)
            mode_info = detect_hashcat_mode(parsed.value, "normal")
            mode = mode_info.mode
            results.setdefault(mode, []).append((rel, parsed.value))
            print(f"[{i}/{total}] {rel}: mode {mode}", flush=True)
        except ValueError as e:
            skipped.append((rel, str(e)))
            print(f"[{i}/{total}] {rel}: skipped", flush=True)
        except Exception as e:
            errors.append((rel, str(e)))
            print(f"[{i}/{total}] {rel}: error", flush=True)

    for mode, entries in results.items():
        hash_file = out_dir / f"mode_{mode}.txt"
        with hash_file.open("w", encoding="utf-8", newline="\n") as fh:
            for rel, hval in entries:
                fh.write(f"{rel}:{hval}\n")

    return {
        "out_dir": out_dir,
        "results": results,
        "errors": errors,
        "skipped": skipped,
        "total": total,
    }


def run_batch_mode(args) -> int:
    folder = Path(args.batch_dir)
    if not folder.exists() or not folder.is_dir():
        print(f"[!] Not a directory: {folder}", file=sys.stderr)
        return 1

    if args.batch_out:
        out_dir = Path(args.batch_out)
    else:
        base_dir = resolve_hash_dir(args)
        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        out_dir = base_dir / f"batch_{ts}"

    result = batch_process_directory(folder, out_dir, recursive=args.batch_recursive)

    print("")
    print("Batch processing complete")
    print(f"  Source:    {folder}")
    print(f"  Output:    {result['out_dir']}")
    print(f"  Total:     {result['total']}")
    print(f"  Processed: {sum(len(v) for v in result['results'].values())}")
    print(f"  Skipped:   {len(result['skipped'])}")
    print(f"  Errors:    {len(result['errors'])}")

    if result["results"]:
        print("")
        print("By mode:")
        for mode, entries in sorted(result["results"].items()):
            hf = result["out_dir"] / f"mode_{mode}.txt"
            print(f"  Mode {mode} ({len(entries)} files): {hf.name}")
            print(f"    hashcat -m {mode} --username \"{hf}\"")

    if result["errors"]:
        print("")
        print("Errors:")
        for rel, msg in result["errors"]:
            print(f"  {rel}: {msg}")

    if result["skipped"]:
        print("")
        print("Skipped (unsupported):")
        for rel, msg in result["skipped"]:
            print(f"  {rel}")

    summary = result["out_dir"] / "summary.txt"
    with summary.open("w", encoding="utf-8", newline="\n") as sf:
        sf.write("Batch processing summary\n")
        sf.write(f"Source: {folder}\n")
        sf.write(f"Recursive: {args.batch_recursive}\n")
        sf.write(f"Total files: {result['total']}\n")
        sf.write(f"Processed: {sum(len(v) for v in result['results'].values())}\n")
        sf.write(f"Skipped: {len(result['skipped'])}\n")
        sf.write(f"Errors: {len(result['errors'])}\n\n")
        sf.write("By mode:\n")
        for mode, entries in sorted(result["results"].items()):
            hf = result["out_dir"] / f"mode_{mode}.txt"
            sf.write(f"  Mode {mode} ({len(entries)} files): {hf}\n")
            sf.write(f"    hashcat -m {mode} --username \"{hf}\"\n")
        if result["errors"]:
            sf.write("\nErrors:\n")
            for rel, msg in result["errors"]:
                sf.write(f"  {rel}: {msg}\n")
        if result["skipped"]:
            sf.write("\nSkipped:\n")
            for rel, msg in result["skipped"]:
                sf.write(f"  {rel}: {msg}\n")

    return 0

def build_command(args: argparse.Namespace | SimpleNamespace, parsed: ParsedHash, mode: int, hash_arg: str | None = None) -> str:
    command: list[str] = [quote_executable(args.hashcat, args.shell)]
    attack = str(args.attack)
    shell = args.shell
    mask = str(args.mask)
    wordlist = absolute_path_text(getattr(args, "wordlist", "") or "")

    if args.shell == "powershell-stop":
        command.append("--%")

    if args.device:
        command.extend(["-d", args.device])

    if hash_arg is None:
        hash_arg = quote_hash(parsed.value, shell)
    command.extend(["-m", str(mode), "-a", attack, hash_arg])

    for index in range(1, 5):
        charset = str(getattr(args, f"charset{index}", "") or "")
        if charset and attack != "0" and f"?{index}" in mask:
            command.extend([f"-{index}", quote_argument(charset, shell)])

    if attack == "0":
        if not wordlist:
            raise ValueError(_t("err_dict_attack_wordlist"))
        command.append(quote_argument(wordlist, shell))
    elif attack == "6":
        if not wordlist:
            raise ValueError(_t("err_hybrid6_wordlist"))
        command.extend([quote_argument(wordlist, shell), mask])
    elif attack == "7":
        if not wordlist:
            raise ValueError(_t("err_hybrid7_wordlist"))
        command.extend([mask, quote_argument(wordlist, shell)])
    else:
        command.append(mask)

    if args.workload:
        command.extend(["-w", args.workload])

    if args.outfile:
        command.extend(["-o", str(args.outfile)])

    return " ".join(command)


def build_show_cache_command(args: argparse.Namespace | SimpleNamespace, parsed: ParsedHash, mode: int, hash_arg: str | None = None) -> str:
    command: list[str] = [quote_executable(args.hashcat, args.shell)]
    shell = args.shell

    if args.shell == "powershell-stop":
        command.append("--%")

    command.extend(["-m", str(mode), "--show"])

    potfile_path = getattr(args, "potfile_path", "") or ""
    if potfile_path:
        command.extend(["--potfile-path", quote_argument(potfile_path, shell)])

    if hash_arg is None:
        hash_arg = quote_hash(parsed.value, shell)
    command.append(hash_arg)
    return " ".join(command)


def build_clear_cache_command(args: argparse.Namespace | SimpleNamespace) -> str:
    potfile_path = getattr(args, "potfile_path", "") or "hashcat.potfile"
    shell = args.shell

    if shell == "cmd":
        return f"del /f /q {quote_argument(potfile_path, shell)}"

    return f"Remove-Item -LiteralPath {quote_argument(potfile_path, 'powershell')} -Force -ErrorAction SilentlyContinue"



def resolve_hash_dir(args) -> Path:
    hc = getattr(args, "hashcat", "") or ""
    if hc and any(sep in hc for sep in ("\\", "/", ":")):
        return Path(hc).parent / "hashtxt"
    return Path.cwd() / "hashtxt"


def save_hash_file(hash_value: str, hash_dir: Path, base: str = "hash") -> Path:
    hash_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    path = hash_dir / f"{base}_{ts}.txt"
    n = 1
    while path.exists():
        path = hash_dir / f"{base}_{ts}_{n}.txt"
        n += 1
    path.write_text(hash_value + "\n", encoding="utf-8")
    return path

def read_input(args: argparse.Namespace) -> ParsedHash:
    if args.hash:
        return ParsedHash(value=args.hash)

    if args.hash_line:
        return parse_john_hash(args.hash_line)

    if args.input:
        input_text = " ".join(args.input)
        input_path = Path(input_text)
        if input_path.exists():
            return run_converter_for_file(input_path)
        return parse_john_hash(input_text)

    stdin_text = sys.stdin.read()
    if not stdin_text.strip():
        raise ValueError(_t("err_no_input"))
    return parse_john_hash(stdin_text)


def make_parser() -> argparse.ArgumentParser:
    config = load_config()
    parser = argparse.ArgumentParser(
        description="JohnCat: turn John extractor output into hashcat commands."
    )
    parser.add_argument("input", nargs="*", help=_t("arg_input"))
    parser.add_argument("--hash-line", help=_t("arg_hash_line"))
    parser.add_argument("--hash", help=_t("arg_hash"))
    parser.add_argument("-m", "--mode", type=int, help=_t("arg_mode"))
    parser.add_argument(
        "--variant",
        choices=("normal", "collider1", "collider2", "sheet-protection"),
        default="normal",
        help=_t("arg_variant"),
    )
    parser.add_argument("-d", "--device", default=config["device"], help=_t("arg_device").format(config["device"]))
    parser.add_argument("-a", "--attack", default=config["attack"], help=_t("arg_attack").format(config["attack"]))
    parser.add_argument("-1", "--charset1", default=config["charset1"], help=_t("arg_charset1").format(config["charset1"]))
    parser.add_argument("-2", "--charset2", default=config["charset2"], help=_t("arg_charset2"))
    parser.add_argument("-3", "--charset3", default=config["charset3"], help=_t("arg_charset3"))
    parser.add_argument("-4", "--charset4", default=config["charset4"], help=_t("arg_charset4"))
    parser.add_argument("--mask", default=config["mask"], help=_t("arg_mask").format(config["mask"]))
    parser.add_argument("--wordlist", "--dict", default=config["default_wordlist"], help=_t("arg_wordlist").format(config["default_wordlist"]))
    parser.add_argument("--shell", choices=("cmd", "powershell", "powershell-stop"), default=config["shell"], help=_t("arg_shell").format(config["shell"]))
    parser.add_argument("--hashcat", default=hashcat_command_from_path(config["hashcat_path"]), help=_t("arg_hashcat"))
    parser.add_argument("-w", "--workload", default=config["workload"] or None, help=_t("arg_workload"))
    parser.add_argument("-o", "--outfile", default=config["outfile"] or None, help=_t("arg_outfile"))
    parser.add_argument("--show-cache", action="store_true", help=_t("arg_show_cache"))
    parser.add_argument("--clear-cache", action="store_true", help=_t("arg_clear_cache"))
    parser.add_argument("--potfile-path", default="", help=_t("arg_potfile_path"))
    parser.add_argument("--list-modes", action="store_true", help=_t("arg_list_modes"))
    parser.add_argument("--only-command", action="store_true", help=_t("arg_only_command"))
    parser.add_argument("--inline-hash", action="store_true", help=_t("arg_inline_hash"))
    parser.add_argument("--batch-dir", default="", help="Process every file in this directory and save hashes grouped by mode")
    parser.add_argument("--batch-out", default="", help="Output directory for batch results (default: hashtxt/batch_TIMESTAMP)")
    parser.add_argument("--batch-recursive", action="store_true", help="Also descend into subdirectories")
    parser.add_argument("--hash-dir", default="", help=_t("arg_hash_dir"))
    return parser


def main() -> int:
    parser = make_parser()
    args = parser.parse_args()

    if args.list_modes:
        print_supported_modes()
        return 0

    if getattr(args, "batch_dir", ""):
        return run_batch_mode(args)

    if args.clear_cache:
        command = build_clear_cache_command(args)
        print(command if args.only_command else f"{_t('clear_cache')}\n{command}")
        return 0

    try:
        parsed = read_input(args)
        mode_info = ModeInfo(args.mode, _t("msg_manual_mode")) if args.mode else detect_hashcat_mode(parsed.value, args.variant)
        if getattr(args, "inline_hash", False):
            hash_arg = None
        else:
            hash_dir = Path(args.hash_dir) if getattr(args, "hash_dir", "") else resolve_hash_dir(args)
            hash_path = save_hash_file(parsed.value, hash_dir)
            hash_arg = quote_argument(str(hash_path), args.shell)

        command = build_show_cache_command(args, parsed, mode_info.mode, hash_arg=hash_arg) if args.show_cache else build_command(args, parsed, mode_info.mode, hash_arg=hash_arg)
    except Exception as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 1

    if args.only_command:
        print(command)
        return 0

    if parsed.source:
        print(_t("msg_source").format(parsed.source))
    if parsed.format_name:
        print(_t("msg_type").format(parsed.format_name))
    print(f"[+] hashcat -m: {mode_info.mode} ({mode_info.description})")
    print(_t("msg_command"))
    print(command)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
