from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any


APP_NAME = "JohnCat"
CONFIG_FILENAME = "config.json"

VALID_SHELLS = {"cmd", "powershell", "powershell-stop"}
VALID_ATTACKS = {"0", "3", "6", "7"}
LEGACY_DEFAULT_MASK = "?1?1?1?1?1?1rd"
LEGACY_TRAILING_MASK = "?1?1?1?1?1?"

DEFAULT_CONFIG: dict[str, str] = {
    "hashcat_path": "",
    "default_wordlist": "dictionary/rockyou.txt",
    "wordlist_dir": "",
    "shell": "powershell",
    "device": "1",
    "attack": "3",
    "charset1": "?l?u?d",
    "charset2": "",
    "charset3": "",
    "charset4": "",
    "mask": "?1?1?1?1?1",
    "workload": "",
    "outfile": "",
}


def app_data_dir() -> Path:
    appdata = os.environ.get("APPDATA")
    if appdata:
        return Path(appdata) / APP_NAME

    if sys.platform == "win32":
        return Path.home() / "AppData" / "Roaming" / APP_NAME

    xdg_config_home = os.environ.get("XDG_CONFIG_HOME")
    if xdg_config_home:
        return Path(xdg_config_home) / APP_NAME

    return Path.home() / ".config" / APP_NAME


def config_path() -> Path:
    return app_data_dir() / CONFIG_FILENAME


def app_base_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def bundled_resource_dir() -> Path:
    resource_dir = os.environ.get("JOHNCAT_RESOURCE_DIR")
    if resource_dir:
        return Path(resource_dir).resolve()

    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        return Path(meipass).resolve()
    return app_base_dir()


def resolve_app_path(value: str | Path) -> Path:
    path = Path(value).expanduser()
    if path.is_absolute() or path.exists():
        return path.resolve()

    for base_dir in (Path.cwd(), bundled_resource_dir(), app_base_dir()):
        candidate = base_dir / path
        if candidate.exists():
            return candidate.resolve()

    return (app_base_dir() / path).resolve()


def detect_hashcat_path() -> str:
    bundled_hashcat = app_base_dir() / "hashcat" / "hashcat.exe"
    if bundled_hashcat.exists():
        return str(bundled_hashcat.parent)

    for executable_name in ("hashcat.exe", "hashcat"):
        found = shutil.which(executable_name)
        if found:
            return str(Path(found).resolve())

    return "hashcat"


def default_config() -> dict[str, str]:
    config = dict(DEFAULT_CONFIG)
    config["hashcat_path"] = detect_hashcat_path()
    return config


def normalize_config(raw_config: dict[str, Any] | None = None) -> dict[str, str]:
    config = default_config()
    if raw_config:
        if "wordlist_dir" not in raw_config and raw_config.get("weak_wordlist_dir") is not None:
            config["wordlist_dir"] = str(raw_config["weak_wordlist_dir"])
        for key in config:
            value = raw_config.get(key)
            if value is not None:
                text_value = str(value)
                if key in {"hashcat_path", "default_wordlist", "shell", "attack", "charset1", "mask"} and not text_value.strip():
                    continue
                config[key] = text_value

    if config["shell"] not in VALID_SHELLS:
        config["shell"] = DEFAULT_CONFIG["shell"]
    if config["attack"] not in VALID_ATTACKS:
        config["attack"] = DEFAULT_CONFIG["attack"]
    if config["mask"] in {LEGACY_DEFAULT_MASK, LEGACY_TRAILING_MASK}:
        config["mask"] = DEFAULT_CONFIG["mask"]

    wordlist_path = config["default_wordlist"].replace("/", "\\").lower()
    if "johncat-tauri-portable\\dictionary\\rockyou.txt" in wordlist_path:
        config["default_wordlist"] = DEFAULT_CONFIG["default_wordlist"]

    return config


def save_config(config: dict[str, str]) -> Path:
    path = config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    normalized = normalize_config(config)
    path.write_text(json.dumps(normalized, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return path


def load_config() -> dict[str, str]:
    path = config_path()
    if not path.exists():
        config = default_config()
        save_config(config)
        return config

    try:
        raw_config = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        raw_config = {}

    config = normalize_config(raw_config if isinstance(raw_config, dict) else {})
    if raw_config != config:
        save_config(config)
    return config
