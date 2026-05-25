# John Converters

This directory contains the converter layer used before JohnCat generates a hashcat command.

## Layout

- `scripts/`: copied John Jumbo `*2john` scripts from `run/`.
- `sources/`: copied John Jumbo source-only converters from `src/`.
- `bin/`: compiled converter executables for source-only integrations.
- `catalog/`: John output markers mapped to hashcat modes.
- `third_party/`: upstream John the Ripper license files kept with the copied code.

## Runtime Status

Ready Python integrations are registered in `registry.py` and run through JohnCat directly. Office uses `scripts/office2john.py`; ZIP uses `scripts/zip2john.py`; BitLocker now prefers `scripts/bitlocker2john.py`; RAR now prefers `scripts/rar2john.py`; KeePass now prefers `scripts/keepass2john.py`; RACF now prefers `scripts/racf2john.py`; GPG now prefers `scripts/gpg2john.py`; and PDF, OpenDocument, iWork, AxCrypt, Android Backup, Password Safe, JKS, Keychain, LUKS, FileVault, DiskCryptor, TrueCrypt/VeraCrypt, VMware VMX, and encrypted PKCS#8 PEM files are staged as Python-script runners.

BitLocker, RAR, KeePass, RACF, and GPG keep their compiled `.exe` files as fallbacks if the Python path fails at runtime.

DMG, PuTTY PPK, OpenVMS UAF raw records, hccap/hccapx, and WPA pcap now also have Python ports in `scripts/`, but JohnCat still treats them as script-only/manual integrations because their John output is not wired into the current hashcat command flow or hashcat has no direct mode for them. The compiled binaries remain available in `bin/` where applicable. The pure Python ZIP converter remains preferred for `.zip`.

Use `build_converters.ps1` to rebuild the standalone C converters with MinGW. `uaf2john.c` no longer needs a compiled Windows helper for basic extraction because `scripts/uaf2john.py` now covers fixed-length raw SYSUAF records. `vncpcap2john.c` is still not built because it needs a Windows libpcap/Npcap development environment.

## Upstream

The copied converter code comes from John the Ripper Jumbo:

- `run/`
- `src/`

When rebuilding standalone converters with `build_converters.ps1`, pass `-JohnSrc` or set the `JOHN_JUMBO_SRC` environment variable to your local John Jumbo `src` directory.

Keep upstream notices and per-file headers intact when updating these files.
