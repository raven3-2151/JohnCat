from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from john_converters.catalog_detector import catalog_formats_summary
from john_converters.registry import converters_summary, supported_suffixes
from johncat_cmd import (
    ModeInfo,
    ParsedHash,
    SUPPORTED_MODES,
    build_command,
    detect_hashcat_mode,
    parse_john_hash,
    run_converter_for_file,
)
from johncat_config import config_path, load_config, resolve_app_path, save_config

WORDLIST_EXTENSIONS = {".txt", ".dic", ".lst", ".list", ".wordlist"}


def clean_path_text(text: str) -> str:
    return str(text or "").strip().strip("\ufeff").strip('"').strip("'").strip()


def quote_powershell_literal(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def quote_cmd_path(value: str) -> str:
    return f'"{value}"'


def resolve_hashcat_target(hashcat_path: str) -> tuple[Path, str]:
    raw_path = clean_path_text(hashcat_path) or load_config()["hashcat_path"]
    path = Path(raw_path).expanduser()

    if path.name.lower() in {"hashcat", "hashcat.exe"} and not any(marker in raw_path for marker in ("\\", "/", ":")):
        return Path.cwd(), raw_path

    if path.suffix.lower() == ".exe":
        return path.parent.resolve(), f".\\{path.name}"

    return path.resolve(), ".\\hashcat.exe"


def resolve_hashcat_exe(workdir: Path, executable: str) -> Path:
    plain_name = executable not in {"", ".\\hashcat.exe"} and not any(marker in executable for marker in ("\\", "/", ":"))
    if plain_name:
        found = shutil.which(executable)
        if found:
            return Path(found).resolve()
    return workdir / executable.replace(".\\", "")


def hashcat_info(hashcat_path: str) -> dict[str, Any]:
    raw_path = clean_path_text(hashcat_path)
    workdir, executable = resolve_hashcat_target(raw_path)
    hashcat_exe = resolve_hashcat_exe(workdir, executable)
    potfile_path = workdir / "hashcat.potfile"
    info: dict[str, Any] = {
        "input": raw_path,
        "workdir": str(workdir),
        "executable": executable,
        "path": str(hashcat_exe),
        "exists": hashcat_exe.exists(),
        "valid": False,
        "version": "",
        "message": "",
        "potfile_path": str(potfile_path),
        "potfile_exists": potfile_path.exists(),
    }

    if not hashcat_exe.exists():
        info["message"] = f"找不到 hashcat.exe：{hashcat_exe}"
        return info

    try:
        proc = subprocess.run(
            [str(hashcat_exe), "--version"],
            cwd=str(workdir),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=12,
        )
    except Exception as exc:
        info["message"] = f"hashcat 验证失败：{exc}"
        return info

    output = "\n".join(part.strip() for part in (proc.stdout, proc.stderr) if part.strip())
    info["returncode"] = proc.returncode
    info["output"] = output
    info["version"] = output.splitlines()[0].strip() if output else ""
    info["valid"] = proc.returncode == 0
    info["message"] = (
        f"hashcat 验证通过：{info['version'] or hashcat_exe}"
        if info["valid"]
        else f"hashcat 验证失败：{output or '没有版本输出'}"
    )
    return info


def wrap_command_for_shell(command: str, hashcat_path: str, shell: str) -> str:
    workdir, _executable = resolve_hashcat_target(hashcat_path)
    workdir_text = str(workdir)
    if shell in {"powershell", "powershell-stop"}:
        return f"Set-Location -LiteralPath {quote_powershell_literal(workdir_text)}; {command}"
    return f"cd /d {quote_cmd_path(workdir_text)} && {command}"


def command_args(settings: dict[str, Any], shell_override: str | None = None) -> SimpleNamespace:
    hashcat_path = clean_path_text(settings.get("hashcat_path", "")) or load_config()["hashcat_path"]
    _workdir, executable = resolve_hashcat_target(hashcat_path)
    return SimpleNamespace(
        hashcat=executable,
        shell=shell_override or str(settings.get("shell") or "powershell"),
        device=str(settings.get("device") or "").strip(),
        attack=str(settings.get("attack") or "3").strip(),
        charset1=str(settings.get("charset1") or "?l?u?d").strip(),
        charset2=str(settings.get("charset2") or "").strip(),
        charset3=str(settings.get("charset3") or "").strip(),
        charset4=str(settings.get("charset4") or "").strip(),
        mask=str(settings.get("mask") or "?1?1?1?1?1").strip(),
        wordlist=str(settings.get("wordlist") or settings.get("default_wordlist") or "").strip(),
        workload=str(settings.get("workload") or "").strip(),
        outfile=str(settings.get("outfile") or "").strip(),
        potfile_path=str(settings.get("potfile_path") or "").strip(),
    )


def merged_settings(payload: dict[str, Any]) -> dict[str, Any]:
    config = load_config()
    settings = dict(config)
    settings.update(payload.get("settings") or {})
    if "wordlist" not in settings:
        settings["wordlist"] = settings.get("default_wordlist", "")
    return settings


def parsed_from_payload(payload: dict[str, Any]) -> ParsedHash:
    input_path = clean_path_text(payload.get("input_path", "") or payload.get("office_path", ""))
    hash_text = str(payload.get("hash_text") or "").strip()

    if input_path:
        path = Path(input_path)
        if not path.exists():
            raise ValueError(f"文件不存在：{path}")
        return run_converter_for_file(path)

    if hash_text:
        return parse_john_hash(hash_text)

    raise ValueError("请先通过“文件 > 打开文件”导入文件，或粘贴 John/hash 文本")


def mode_payload(mode_info: ModeInfo) -> dict[str, Any]:
    return {
        "mode": mode_info.mode,
        "description": mode_info.description,
        "format_id": mode_info.format_id,
        "format_name": mode_info.format_name,
        "status": mode_info.status,
        "candidates": mode_info.candidates or [],
    }


def parsed_payload(parsed: ParsedHash, mode_info: ModeInfo) -> dict[str, Any]:
    return {
        "hash": parsed.value,
        "source": parsed.source,
        "raw_line": parsed.raw_line,
        "raw_output": parsed.raw_output,
        "format_id": parsed.format_id,
        "format_name": parsed.format_name,
        "status": parsed.status,
        "mode": mode_payload(mode_info),
    }


def wordlist_payload(path: Path, source: str, root: Path | None = None) -> dict[str, Any]:
    label = path.name if root is None else str(path.relative_to(root))
    return {
        "name": path.name,
        "label": label,
        "path": str(path),
        "size": path.stat().st_size,
        "source": source,
    }


def collect_wordlists(directory: Path, source: str, root: Path | None = None) -> list[dict[str, Any]]:
    if not directory.exists() or not directory.is_dir():
        return []

    wordlists: list[dict[str, Any]] = []
    for path in sorted(directory.iterdir()):
        if path.is_file() and path.suffix.lower() in WORDLIST_EXTENSIONS:
            wordlists.append(wordlist_payload(path, source, root))
    return wordlists


def action_state(_payload: dict[str, Any]) -> dict[str, Any]:
    config = load_config()
    dictionary_dir = resolve_app_path("dictionary")
    bundled_rockyou = dictionary_dir / "rockyou.txt"
    dictionaries = [wordlist_payload(bundled_rockyou, "bundled")] if bundled_rockyou.exists() else []
    wordlist_dir_text = clean_path_text(config.get("wordlist_dir", ""))
    wordlist_dir = resolve_app_path(wordlist_dir_text) if wordlist_dir_text else None
    wordlists = collect_wordlists(wordlist_dir, "directory", wordlist_dir) if wordlist_dir else []

    workdir, executable = resolve_hashcat_target(config["hashcat_path"])
    hashcat_exe = resolve_hashcat_exe(workdir, executable)
    potfile_path = workdir / "hashcat.potfile"
    return {
        "app_name": "JohnCat",
        "config": config,
        "config_path": str(config_path()),
        "dictionary_dir": str(dictionary_dir),
        "dictionaries": dictionaries,
        "wordlist_dir": str(wordlist_dir) if wordlist_dir else "",
        "wordlists": wordlists,
        "hashcat": {
            "workdir": str(workdir),
            "executable": executable,
            "path": str(hashcat_exe),
            "exists": hashcat_exe.exists(),
            "potfile_path": str(potfile_path),
            "potfile_exists": potfile_path.exists(),
        },
        "converters": converters_summary(),
        "supported_suffixes": list(supported_suffixes()),
        "catalog_formats": catalog_formats_summary(),
        "modes": [{"name": name, "mode": mode, "variant": variant} for name, mode, variant in SUPPORTED_MODES],
    }


def action_validate_hashcat(payload: dict[str, Any]) -> dict[str, Any]:
    settings = merged_settings(payload)
    raw_path = clean_path_text(payload.get("hashcat_path", "") or settings.get("hashcat_path", ""))
    return hashcat_info(raw_path)


def action_save_config(payload: dict[str, Any]) -> dict[str, Any]:
    current = load_config()
    incoming = payload.get("config") or payload.get("settings") or {}
    for key in current:
        if key in incoming:
            current[key] = str(incoming[key])

    if "wordlist" in incoming:
        current["default_wordlist"] = str(incoming["wordlist"])

    path = save_config(current)
    return {"config": load_config(), "config_path": str(path)}


def action_extract(payload: dict[str, Any]) -> dict[str, Any]:
    settings = merged_settings(payload)
    parsed = parsed_from_payload(payload)
    mode_info = detect_hashcat_mode(parsed.value, str(settings.get("variant") or "normal"))
    return parsed_payload(parsed, mode_info)


def action_generate(payload: dict[str, Any]) -> dict[str, Any]:
    settings = merged_settings(payload)
    parsed = parsed_from_payload(payload)
    mode_info = detect_hashcat_mode(parsed.value, str(settings.get("variant") or "normal"))
    shell = str(settings.get("shell") or "powershell")
    args = command_args(settings, shell)
    raw_command = build_command(args, parsed, mode_info.mode)
    command = wrap_command_for_shell(raw_command, str(settings.get("hashcat_path") or ""), shell)
    return {**parsed_payload(parsed, mode_info), "command": command}


def action_show_cache(payload: dict[str, Any]) -> dict[str, Any]:
    settings = merged_settings(payload)
    input_path = clean_path_text(payload.get("input_path", "") or payload.get("office_path", ""))
    hash_text = str(payload.get("hash_text") or "").strip()
    workdir, executable = resolve_hashcat_target(str(settings.get("hashcat_path") or ""))
    hashcat_exe = resolve_hashcat_exe(workdir, executable)
    potfile_path = workdir / "hashcat.potfile"

    if not input_path and not hash_text:
        if not potfile_path.exists():
            return {"output": f"缓存文件不存在：{potfile_path}", "potfile_path": str(potfile_path), "exists": False}
        data = potfile_path.read_bytes()
        return {"output": data[:1024 * 1024].decode("utf-8", errors="replace") or "缓存文件为空", "potfile_path": str(potfile_path), "exists": True}

    parsed = parsed_from_payload(payload)
    mode_info = detect_hashcat_mode(parsed.value, str(settings.get("variant") or "normal"))
    if not hashcat_exe.exists():
        raise FileNotFoundError(f"找不到 hashcat.exe：{hashcat_exe}")

    proc = subprocess.run(
        [str(hashcat_exe), "-m", str(mode_info.mode), "--show", parsed.value],
        cwd=str(workdir),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    output = "\n".join(part.strip() for part in (proc.stdout, proc.stderr) if part.strip())
    return {
        **parsed_payload(parsed, mode_info),
        "output": output or "当前 hash 没有缓存结果",
        "returncode": proc.returncode,
        "potfile_path": str(potfile_path),
    }


def action_clear_cache(payload: dict[str, Any]) -> dict[str, Any]:
    settings = merged_settings(payload)
    workdir, _executable = resolve_hashcat_target(str(settings.get("hashcat_path") or ""))
    potfile_path = workdir / "hashcat.potfile"
    existed = potfile_path.exists()
    if existed:
        potfile_path.unlink()
    return {"potfile_path": str(potfile_path), "deleted": existed}


def action_hashcat_devices(payload: dict[str, Any]) -> dict[str, Any]:
    settings = merged_settings(payload)
    workdir, executable = resolve_hashcat_target(str(settings.get("hashcat_path") or ""))
    hashcat_exe = resolve_hashcat_exe(workdir, executable)
    if not hashcat_exe.exists():
        raise FileNotFoundError(f"找不到 hashcat.exe：{hashcat_exe}")

    proc = subprocess.run(
        [str(hashcat_exe), "-I"],
        cwd=str(workdir),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    output = "\n".join(part for part in (proc.stdout, proc.stderr) if part)
    return {"output": output.strip(), "returncode": proc.returncode}


def action_run_hashcat(payload: dict[str, Any]) -> dict[str, Any]:
    generated = action_generate(payload)
    command = generated["command"]
    creationflags = getattr(subprocess, "CREATE_NEW_CONSOLE", 0)
    subprocess.Popen(
        ["powershell.exe", "-NoExit", "-ExecutionPolicy", "Bypass", "-Command", command],
        creationflags=creationflags,
    )
    return {**generated, "started": True}


ACTIONS = {
    "state": action_state,
    "save_config": action_save_config,
    "extract": action_extract,
    "generate": action_generate,
    "show_cache": action_show_cache,
    "clear_cache": action_clear_cache,
    "validate_hashcat": action_validate_hashcat,
    "hashcat_devices": action_hashcat_devices,
    "run_hashcat": action_run_hashcat,
}


def respond(payload: dict[str, Any]) -> None:
    print(json.dumps(payload, ensure_ascii=True))


def main() -> int:
    if len(sys.argv) < 2:
        respond({"ok": False, "error": "Missing action"})
        return 1

    action = sys.argv[1]
    try:
        payload = json.loads(sys.argv[2]) if len(sys.argv) >= 3 and sys.argv[2] else {}
        handler = ACTIONS[action]
        result = handler(payload if isinstance(payload, dict) else {})
        respond({"ok": True, "result": result})
        return 0
    except KeyError:
        respond({"ok": False, "error": f"Unknown action: {action}"})
        return 1
    except Exception as exc:
        respond({"ok": False, "error": str(exc)})
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
