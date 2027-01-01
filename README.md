# JohnCat

A GUI wrapper that turns John the Ripper's `*2john` output into runnable hashcat commands.

This is a PyQt6 port of the original [JohnCat](https://github.com/Cava1i/JohnCat) (Tauri-based), adapted to:

- run entirely on Windows with native Python + PyQt6 (no Node.js / Rust / WebView2 needed)
- support hashcat v8.1.0 mode renumbering (e.g. RAR3 -> 46700, RAR5 -> 46800)
- provide a Japanese / English / Chinese UI

## Features

- Select a target file and automatically pick the matching `*2john` converter
- Auto-detect the hashcat mode, or override it manually
- Switch the UI language between 日本語 / English / 中文
- Choose the hashcat device from a list parsed from `hashcat -I`
- Configure mask / incremental attacks with min/max length and custom charsets
- File pickers for the hashcat executable and wordlist
- Extracted hashes are saved to timestamped files (hash_YYYYMMDD_HHMMSS.txt) in a hashtxt/ subfolder next to hashcat.exe and passed by path (avoids the Windows command-line length limit; use --inline-hash for legacy behavior)
- Extracted hashes are saved to timestamped files (e.g. hash_YYYYMMDD_HHMMSS.txt) next to hashcat.exe and passed by path (avoids the Windows command-line length limit; use --inline-hash for legacy behavior)

## Requirements

- Windows 11
- Python 3.12+ (native Windows install; MSYS2 Python is not recommended for the GUI)
- PyQt6 (`python -m pip install PyQt6`)
- hashcat (set its path in the GUI)
- `dictionary/rockyou.txt` (see below)

## Run

    python johncat_gui.py

The GUI language is persisted via QSettings. The CLI (`johncat_cmd.py`) is also usable from a terminal.

## Build a standalone exe (optional)

    pyinstaller --onefile --windowed --name JohnCat ^
      --add-data "john_converters;john_converters" ^
      --add-data "dictionary;dictionary" ^
      johncat_gui.py

The resulting exe is written to `dist/JohnCat.exe`. Requires `pyinstaller` (`python -m pip install pyinstaller`).

## Dictionary

`dictionary/rockyou.txt` is required for wordlist and hybrid attacks. It is not tracked in git due to its size (~134 MB). Obtain it from:

https://github.com/brannondorsey/naive-hashcat/releases/download/data/rockyou.txt

Place it at `dictionary/rockyou.txt` next to `johncat_gui.py` (or select it via the GUI).

## hashcat mode notes (v8.1.0)

- RAR 3.x: mode `46700` (replaces 12500 / 23700 / 23800)
- RAR 5.x: mode `46800` (replaces 13000)

The bundled catalog has been updated accordingly.

## Credits

- [hashcat/hashcat](https://github.com/hashcat/hashcat)
- [openwall/john](https://github.com/openwall/john) (John the Ripper Jumbo, `*2john` converters)
- Original JohnCat by Cava1i: https://github.com/Cava1i/JohnCat

## License

MIT License. See [LICENSE](LICENSE).
## Distribution notes (one-dir build)

The one-dir build (dist\JohnCat\) does not include dictionary/rockyou.txt.
Place your own ockyou.txt at:

    dist\JohnCat\dictionary\rockyou.txt

or select it via the GUI's wordlist picker.
