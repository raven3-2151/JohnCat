#!/usr/bin/env python3
from __future__ import annotations

import argparse
import contextlib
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

    raise ValueError("没有在输入中找到 John/hashcat 可识别的 hash 标记")


def parse_office_hash(text: str) -> ParsedHash:
    parsed = parse_john_hash(text)
    if parsed.format_id and parsed.format_id != "office":
        raise ValueError(f"输入不是 Office hash，而是 {parsed.format_name or parsed.format_id}")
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
            raise ValueError("collider #1 只适用于 oldoffice$0/$1 或 oldoffice$3")
        elif variant == "collider2":
            if version in (0, 1):
                return ModeInfo(9720, "Office 97-2003, MD5 + RC4, collider #2", "office", "Microsoft Office", "direct")
            if version == 3:
                return ModeInfo(9820, "Office 97-2003, SHA1 + RC4, collider #2", "office", "Microsoft Office", "direct")
            raise ValueError("collider #2 只适用于 oldoffice$0/$1 或 oldoffice$3")
        raise ValueError(f"无法自动识别 oldoffice${version} 对应的 hashcat -m")

    if variant in {"collider1", "collider2"}:
        raise ValueError("collider 模式只适用于 MS Office <= 2003 的 $oldoffice$ hash")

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
        raise ValueError(f"无法自动识别 Office {version} 对应的 hashcat -m")

    return None


def detect_hashcat_mode(hash_value: str, variant: str = "normal") -> ModeInfo:
    office_mode = detect_office_mode(hash_value, variant)
    if office_mode:
        return office_mode

    matches = find_matches(hash_value)
    if not matches:
        raise ValueError("无法识别 hash 类型；后续可在 john_converters/catalog 中补充 marker 或手动指定 -m")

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
    raise ValueError(f"{fmt.get('name')} 需要根据子格式选择 hashcat 模式：{candidate_text}")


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
        raise FileNotFoundError(f"找不到 office2john.py: {office2john}")

    proc = subprocess.run(
        [sys.executable, str(office2john), str(office_file)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        env={**os.environ, "PYTHONIOENCODING": "utf-8"},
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
            raise RuntimeError("office2john.py 缺少 olefile 依赖，请先运行：python -m pip install olefile")
        raise RuntimeError(f"office2john.py 执行失败：\n{output.strip()}")

    raise ValueError("office2john.py 没有输出可识别的 Office hash")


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
            raise RuntimeError("office2john.py 缺少 olefile 依赖，请先运行：python -m pip install olefile")
        raise RuntimeError(f"office2john.py 执行失败：\n{output.strip()}")

    return output


def system_exit_status(exc: SystemExit) -> int:
    if exc.code is None:
        return 0
    if isinstance(exc.code, int):
        return exc.code
    return 1


def run_python_script_converter(input_file: Path, script_path: Path) -> ParsedHash:
    if not script_path.exists():
        raise FileNotFoundError(f"找不到 John 转换脚本：{script_path}")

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
            raise RuntimeError(f"{script_path.name} 执行失败：{runtime_error}{detail}") from runtime_error
        if return_code != 0:
            raise RuntimeError(f"{script_path.name} 执行失败，退出码 {return_code}：\n{output.strip()}")
        raise ValueError(f"{script_path.name} 没有输出可识别的 John/hashcat hash：\n{output.strip()}")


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
        raise FileNotFoundError(f"找不到 John 转换器可执行文件：{binary_path}")

    proc = subprocess.run(
        [str(binary_path), str(input_file)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        cwd=str(binary_path.parent),
    )
    output = "\n".join(part for part in (proc.stdout, proc.stderr) if part)
    try:
        return parsed_converter_output(output, input_file)
    except ValueError:
        if proc.returncode != 0:
            raise RuntimeError(f"{binary_path.name} 执行失败，退出码 {proc.returncode}：\n{output.strip()}")
        raise ValueError(f"{binary_path.name} 没有输出可识别的 John/hashcat hash：\n{output.strip()}")


def converter_unavailable_message(converter: JohnConverter) -> str:
    if converter.runner == "perl-script":
        return (
            f"{converter.label} 转换脚本已复制到 john_converters/{converter.script_name}，"
            "但当前还没有打包 Perl 运行时。后续可以接入 Perl，或改用编译后的可执行转换器。"
        )

    if converter.runner == "script-only":
        return f"{converter.label} Python script is bundled at john_converters/{converter.script_name}, but JohnCat cannot generate a direct hashcat command for this format yet. {converter.notes}"

    if converter.runner == "executable":
        source = f"john_converters/{converter.source_name}" if converter.source_name else "John Jumbo src"
        binary = f"john_converters/{converter.binary_name}" if converter.binary_name else "john_converters/bin/"
        return (
            f"{converter.label} 转换器源码已复制到 {source}，但还没有可运行的 {binary}。"
            "请先从 John Jumbo 编译对应转换器，再把 exe 放入 john_converters/bin。"
        )

    if converter.runner == "compiled-only":
        binary = f"john_converters/{converter.binary_name}" if converter.binary_name else "john_converters/bin/"
        return (
            f"{converter.label} 转换器已编译到 {binary}，"
            f"但当前 JohnCat 不会自动为该输出生成 hashcat 命令。{converter.notes}"
        )

    return f"{converter.label} 转换器已登记，但当前状态为 {converter.status}，尚不可运行。"


def run_converter_for_file(input_file: Path) -> ParsedHash:
    converter = converter_for_path(input_file)
    if not converter:
        raise ValueError(f"暂未接入该文件类型的 John 转换器：{input_file.suffix or input_file.name}")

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


def build_command(args: argparse.Namespace | SimpleNamespace, parsed: ParsedHash, mode: int) -> str:
    command: list[str] = [quote_executable(args.hashcat, args.shell)]
    attack = str(args.attack)
    shell = args.shell
    mask = str(args.mask)
    wordlist = absolute_path_text(getattr(args, "wordlist", "") or "")

    if args.shell == "powershell-stop":
        command.append("--%")

    if args.device:
        command.extend(["-d", args.device])

    command.extend(["-m", str(mode), "-a", attack, quote_hash(parsed.value, shell)])

    for index in range(1, 5):
        charset = str(getattr(args, f"charset{index}", "") or "")
        if charset and attack != "0" and f"?{index}" in mask:
            command.extend([f"-{index}", quote_argument(charset, shell)])

    if attack == "0":
        if not wordlist:
            raise ValueError("字典攻击 -a 0 需要选择字典文件")
        command.append(quote_argument(wordlist, shell))
    elif attack == "6":
        if not wordlist:
            raise ValueError("混合攻击 -a 6 需要选择字典文件")
        command.extend([quote_argument(wordlist, shell), mask])
    elif attack == "7":
        if not wordlist:
            raise ValueError("混合攻击 -a 7 需要选择字典文件")
        command.extend([mask, quote_argument(wordlist, shell)])
    else:
        command.append(mask)

    if args.workload:
        command.extend(["-w", args.workload])

    if args.outfile:
        command.extend(["-o", str(args.outfile)])

    return " ".join(command)


def build_show_cache_command(args: argparse.Namespace | SimpleNamespace, parsed: ParsedHash, mode: int) -> str:
    command: list[str] = [quote_executable(args.hashcat, args.shell)]
    shell = args.shell

    if args.shell == "powershell-stop":
        command.append("--%")

    command.extend(["-m", str(mode), "--show"])

    potfile_path = getattr(args, "potfile_path", "") or ""
    if potfile_path:
        command.extend(["--potfile-path", quote_argument(potfile_path, shell)])

    command.append(quote_hash(parsed.value, shell))
    return " ".join(command)


def build_clear_cache_command(args: argparse.Namespace | SimpleNamespace) -> str:
    potfile_path = getattr(args, "potfile_path", "") or "hashcat.potfile"
    shell = args.shell

    if shell == "cmd":
        return f"del /f /q {quote_argument(potfile_path, shell)}"

    return f"Remove-Item -LiteralPath {quote_argument(potfile_path, 'powershell')} -Force -ErrorAction SilentlyContinue"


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
        raise ValueError("请提供文件路径、John 输出行，或通过标准输入传入 hash")
    return parse_john_hash(stdin_text)


def make_parser() -> argparse.ArgumentParser:
    config = load_config()
    parser = argparse.ArgumentParser(
        description="JohnCat: turn John extractor output into hashcat commands."
    )
    parser.add_argument("input", nargs="*", help="文件路径或 John 输出行，例如 file.xls:$oldoffice$4*...")
    parser.add_argument("--hash-line", help="直接传入 John 输出的一整行")
    parser.add_argument("--hash", help="直接传入纯 hash")
    parser.add_argument("-m", "--mode", type=int, help="手动指定 hashcat 模式；不填则自动识别")
    parser.add_argument(
        "--variant",
        choices=("normal", "collider1", "collider2", "sheet-protection"),
        default="normal",
        help="Office 变体；非 Office hash 使用 normal",
    )
    parser.add_argument("-d", "--device", default=config["device"], help=f"hashcat 设备编号，默认 {config['device']}")
    parser.add_argument("-a", "--attack", default=config["attack"], help=f"hashcat 攻击模式，默认 {config['attack']}")
    parser.add_argument("-1", "--charset1", default=config["charset1"], help=f"自定义字符集 ?1，默认 {config['charset1']}")
    parser.add_argument("-2", "--charset2", default=config["charset2"], help="自定义字符集 ?2")
    parser.add_argument("-3", "--charset3", default=config["charset3"], help="自定义字符集 ?3")
    parser.add_argument("-4", "--charset4", default=config["charset4"], help="自定义字符集 ?4")
    parser.add_argument("--mask", default=config["mask"], help=f"掩码，默认 {config['mask']}")
    parser.add_argument("--wordlist", "--dict", default=config["default_wordlist"], help=f"字典文件路径，默认 {config['default_wordlist']}")
    parser.add_argument("--shell", choices=("cmd", "powershell", "powershell-stop"), default=config["shell"], help=f"输出命令适配的 shell，默认 {config['shell']}")
    parser.add_argument("--hashcat", default=hashcat_command_from_path(config["hashcat_path"]), help="hashcat 程序名或完整路径")
    parser.add_argument("-w", "--workload", default=config["workload"] or None, help="hashcat 工作负载，例如 3 或 4")
    parser.add_argument("-o", "--outfile", default=config["outfile"] or None, help="hashcat 输出文件路径")
    parser.add_argument("--show-cache", action="store_true", help="生成 hashcat --show 命令，查看当前 hash 的 potfile 缓存结果")
    parser.add_argument("--clear-cache", action="store_true", help="生成清除 hashcat.potfile 缓存的命令；可配合 --potfile-path")
    parser.add_argument("--potfile-path", default="", help="自定义 hashcat potfile 路径；用于 --show-cache 或 --clear-cache")
    parser.add_argument("--list-modes", action="store_true", help="列出支持的 hashcat 模式和 catalog 格式")
    parser.add_argument("--only-command", action="store_true", help="只打印最终命令")
    return parser


def main() -> int:
    parser = make_parser()
    args = parser.parse_args()

    if args.list_modes:
        print_supported_modes()
        return 0

    if args.clear_cache:
        command = build_clear_cache_command(args)
        print(command if args.only_command else f"[+] 清除 hashcat potfile 缓存命令：\n{command}")
        return 0

    try:
        parsed = read_input(args)
        mode_info = ModeInfo(args.mode, "手动指定") if args.mode else detect_hashcat_mode(parsed.value, args.variant)
        command = build_show_cache_command(args, parsed, mode_info.mode) if args.show_cache else build_command(args, parsed, mode_info.mode)
    except Exception as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 1

    if args.only_command:
        print(command)
        return 0

    if parsed.source:
        print(f"[+] 来源: {parsed.source}")
    if parsed.format_name:
        print(f"[+] 类型: {parsed.format_name}")
    print(f"[+] hashcat -m: {mode_info.mode} ({mode_info.description})")
    print("[+] 命令：")
    print(command)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
