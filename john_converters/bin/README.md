# Converter Binaries

Compiled converter executables live here when a John converter only exists as C source.

JohnCat still auto-runs these executables:

- `gpg2john.exe`

These executables are kept as Python fallbacks:

- `bitlocker2john.exe`
- `rar2john.exe`
- `keepass2john.exe`
- `racf2john.exe`

These are compiled too, but are kept for manual use, Python parity, or future wiring because their output is not directly used by the current hashcat command flow:

- `dmg2john.exe`
- `hccap2john.exe`
- `putty2john.exe`
- `wpapcap2john.exe`
- `zip2john.exe`

Rebuild them with `..\build_converters.ps1`.
