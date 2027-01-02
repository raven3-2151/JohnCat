"""Pure hashcat-argument building logic, with no PyQt6 dependency.

Extracted from MainWindow._common_args so it can be unit-tested without
constructing a QApplication / any widgets.
"""

from __future__ import annotations

# hashcat attack modes that take a --mask (and therefore a -1 custom
# charset, and support --increment / --increment-min / --increment-max):
# 3 = Brute-force, 6 = Hybrid wordlist+mask, 7 = Hybrid mask+wordlist.
MASK_ATTACK_MODES = ("3", "6", "7")

# hashcat attack modes that take a --wordlist.
WORDLIST_ATTACK_MODES = ("0", "6", "7")


def build_common_args(
    mode: str,
    attack: str,
    charset1: str,
    increment_enabled: bool,
    max_len: int,
    mask: str,
    wordlist: str,
    shell: str,
    device,
    hashcat_path: str,
    hash_dir: str,
) -> list[str]:
    """Build the list of CLI args shared by generate/show-cache/clear-cache.

    Mirrors the previous MainWindow._common_args exactly; only the data
    source changed (plain values in, instead of reading widgets directly).
    """
    args: list[str] = []

    mode = (mode or "").strip()
    if mode:
        args += ["-m", mode]

    args += ["-a", attack]

    if attack in MASK_ATTACK_MODES:
        cs1 = (charset1 or "").strip()
        if cs1:
            args += ["-1", cs1]
        if increment_enabled:
            m = "?1" * max_len
        else:
            m = (mask or "").strip()
        if m:
            args += ["--mask", m]

    if attack in WORDLIST_ATTACK_MODES:
        wl = (wordlist or "").strip()
        if wl:
            args += ["--wordlist", wl]

    args += ["--shell", shell]

    if device is not None:
        args += ["-d", str(device)]

    hc = (hashcat_path or "").strip()
    if hc:
        args += ["--hashcat", hc]

    hd = (hash_dir or "").strip()
    if hd:
        args += ["--hash-dir", hd]

    return args