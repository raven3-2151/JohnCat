from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


CONVERTER_ROOT = Path(__file__).resolve().parent

OFFICE_SUFFIXES = (
    ".doc",
    ".docx",
    ".docm",
    ".dot",
    ".dotx",
    ".dotm",
    ".xls",
    ".xlsx",
    ".xlsm",
    ".xlsb",
    ".xlt",
    ".xltx",
    ".xltm",
    ".ppt",
    ".pptx",
    ".pptm",
    ".pot",
    ".potx",
    ".potm",
    ".pps",
    ".ppsx",
    ".ppsm",
)

RUNNABLE_SCRIPT_RUNNERS = {"office-module", "python-script"}
COMPILED_ONLY_RUNNER = "compiled-only"
SCRIPT_ONLY_RUNNER = "script-only"


@dataclass(frozen=True)
class JohnConverter:
    id: str
    label: str
    suffixes: tuple[str, ...]
    runner: str
    status: str
    script_name: str = ""
    binary_name: str = ""
    source_name: str = ""
    notes: str = ""

    def supports(self, path: str | Path) -> bool:
        return Path(path).suffix.lower() in self.suffixes

    def script_path(self) -> Path:
        return CONVERTER_ROOT / self.script_name

    def binary_path(self) -> Path:
        return CONVERTER_ROOT / self.binary_name

    def source_path(self) -> Path:
        return CONVERTER_ROOT / self.source_name

    def is_ready(self) -> bool:
        if self.runner in RUNNABLE_SCRIPT_RUNNERS:
            return bool(self.script_name) and self.script_path().exists()
        if self.runner == "executable":
            return bool(self.binary_name) and self.binary_path().exists()
        return False


OFFICE_CONVERTER = JohnConverter(
    id="office",
    label="Microsoft Office",
    script_name="scripts/office2john.py",
    suffixes=OFFICE_SUFFIXES,
    runner="office-module",
    status="ready",
)

PYTHON_CONVERTERS = (
    JohnConverter(
        id="pdf",
        label="PDF",
        script_name="scripts/pdf2john.py",
        suffixes=(".pdf",),
        runner="python-script",
        status="ready",
    ),
    JohnConverter(
        id="odf",
        label="LibreOffice / OpenDocument",
        script_name="scripts/libreoffice2john.py",
        suffixes=(".odt", ".ods", ".odp", ".odg", ".ott", ".ots"),
        runner="python-script",
        status="ready",
    ),
    JohnConverter(
        id="iwork",
        label="Apple iWork",
        script_name="scripts/iwork2john.py",
        suffixes=(".pages", ".numbers", ".key"),
        runner="python-script",
        status="ready",
    ),
    JohnConverter(
        id="axcrypt",
        label="AxCrypt",
        script_name="scripts/axcrypt2john.py",
        suffixes=(".axx",),
        runner="python-script",
        status="ready",
    ),
    JohnConverter(
        id="android_backup",
        label="Android Backup",
        script_name="scripts/androidbackup2john.py",
        suffixes=(".ab",),
        runner="python-script",
        status="ready",
    ),
    JohnConverter(
        id="pwsafe",
        label="Password Safe",
        script_name="scripts/pwsafe2john.py",
        suffixes=(".psafe", ".psafe3"),
        runner="python-script",
        status="ready",
    ),
    JohnConverter(
        id="jks_keystore",
        label="Java JKS Keystore",
        script_name="scripts/keystore2john.py",
        suffixes=(".jks", ".keystore"),
        runner="python-script",
        status="ready",
    ),
    JohnConverter(
        id="apple_keychain",
        label="Apple Keychain",
        script_name="scripts/keychain2john.py",
        suffixes=(".keychain",),
        runner="python-script",
        status="ready",
    ),
    JohnConverter(
        id="luks",
        label="LUKS",
        script_name="scripts/luks2john.py",
        suffixes=(".luks",),
        runner="python-script",
        status="ready",
        notes="LUKS1 only, matching John Jumbo behavior.",
    ),
    JohnConverter(
        id="filevault2",
        label="FileVault 2",
        script_name="scripts/fvde2john.py",
        suffixes=(".fvde",),
        runner="python-script",
        status="ready",
    ),
    JohnConverter(
        id="diskcryptor",
        label="DiskCryptor",
        script_name="scripts/diskcryptor2john.py",
        suffixes=(".dc",),
        runner="python-script",
        status="ready",
    ),
    JohnConverter(
        id="truecrypt",
        label="TrueCrypt / VeraCrypt",
        script_name="scripts/truecrypt2john.py",
        suffixes=(".tc", ".hc", ".vc"),
        runner="python-script",
        status="ready",
        notes="Hashcat mode may need manual selection for the selected KDF/cipher.",
    ),
    JohnConverter(
        id="vmware_vmx",
        label="VMware VMX",
        script_name="scripts/vmx2john.py",
        suffixes=(".vmx",),
        runner="python-script",
        status="ready",
    ),
    JohnConverter(
        id="pem_pkcs8",
        label="PKCS#8 PEM Private Key",
        script_name="scripts/pem2john.py",
        suffixes=(".pem",),
        runner="python-script",
        status="ready",
    ),
)

STAGED_CONVERTERS = (
    JohnConverter(
        id="7zip",
        label="7-Zip",
        script_name="scripts/7z2john.py",
        suffixes=(".7z",),
        runner="python-script",
        status="ready",
        notes="Python converter covers common AES-encrypted 7z archives with readable headers.",
    ),
    JohnConverter(
        id="zip",
        label="ZIP / PKZIP",
        script_name="scripts/zip2john.py",
        source_name="sources/zip2john.c",
        suffixes=(".zip", ".zipx"),
        runner="python-script",
        status="ready",
        notes="Pure Python ZIP/ZIPX converter is preferred; upstream C source is kept for reference.",
    ),
    JohnConverter(
        id="sfx",
        label="ZIP / 7z self-extracting EXE",
        script_name="scripts/sfx2john.py",
        suffixes=(".exe",),
        runner="python-script",
        status="ready",
        notes="Detects ZIP SFX and 7z SFX payloads inside EXE files.",
    ),
    JohnConverter(
        id="zpaq",
        label="ZPAQ",
        script_name="scripts/zpaq2john.py",
        suffixes=(".zpaq",),
        runner=SCRIPT_ONLY_RUNNER,
        status="no_hashcat_direct_mode",
        notes="hashcat 6.2.5 does not include a direct ZPAQ mode, so JohnCat cannot generate a runnable hashcat command yet.",
    ),
    JohnConverter(
        id="rar",
        label="RAR",
        script_name="scripts/rar2john.py",
        binary_name="bin/rar2john.exe",
        source_name="sources/rar2john.c",
        suffixes=(".rar",),
        runner="python-script",
        status="ready",
        notes="Python converter is preferred; compiled executable remains bundled as a fallback.",
    ),
    JohnConverter(
        id="keepass",
        label="KeePass",
        script_name="scripts/keepass2john.py",
        binary_name="bin/keepass2john.exe",
        source_name="sources/keepass2john.c",
        suffixes=(".kdb", ".kdbx"),
        runner="python-script",
        status="ready",
        notes="Python converter is preferred; compiled executable remains bundled as a fallback.",
    ),
    JohnConverter(
        id="bitlocker",
        label="BitLocker",
        script_name="scripts/bitlocker2john.py",
        binary_name="bin/bitlocker2john.exe",
        source_name="sources/bitlocker2john.c",
        suffixes=(".bitlocker", ".fve", ".vhd", ".vhdx"),
        runner="python-script",
        status="ready",
        notes="Python converter is preferred; compiled executable remains bundled as a fallback.",
    ),
    JohnConverter(
        id="gpg",
        label="GPG secret keys",
        script_name="scripts/gpg2john.py",
        binary_name="bin/gpg2john.exe",
        source_name="sources/gpg2john.c",
        suffixes=(".gpg", ".pgp", ".asc"),
        runner="python-script",
        status="ready",
        notes="Python converter is preferred for common secret key and symmetric GPG packets; the compiled executable remains bundled as a fallback.",
    ),
    JohnConverter(
        id="racf",
        label="RACF",
        script_name="scripts/racf2john.py",
        binary_name="bin/racf2john.exe",
        source_name="sources/racf2john.c",
        suffixes=(".racf",),
        runner="python-script",
        status="ready",
        notes="Python converter is preferred; compiled executable remains bundled as a fallback.",
    ),
    JohnConverter(
        id="dmg",
        label="Apple DMG",
        script_name="scripts/dmg2john.py",
        binary_name="bin/dmg2john.exe",
        source_name="sources/dmg2john.c",
        suffixes=(".dmg",),
        runner=SCRIPT_ONLY_RUNNER,
        status="script_not_hashcat_direct",
        notes="Python script is bundled, but JohnCat does not auto-generate hashcat commands for $dmg$ output.",
    ),
    JohnConverter(
        id="putty",
        label="PuTTY PPK",
        script_name="scripts/putty2john.py",
        binary_name="bin/putty2john.exe",
        source_name="sources/putty2john.c",
        suffixes=(".ppk",),
        runner=SCRIPT_ONLY_RUNNER,
        status="script_not_hashcat_direct",
        notes="Python script is bundled, but JohnCat does not auto-generate hashcat commands for $putty$ output.",
    ),
    JohnConverter(
        id="hccap",
        label="WPA hccap/hccapx",
        script_name="scripts/hccap2john.py",
        binary_name="bin/hccap2john.exe",
        source_name="sources/hccap2john.c",
        suffixes=(".hccap", ".hccapx"),
        runner=SCRIPT_ONLY_RUNNER,
        status="script_hashcat_uses_capture_file",
        notes="Python script is bundled, but hashcat uses WPA capture formats directly rather than John $WPAPSK$ text.",
    ),
    JohnConverter(
        id="wpapcap",
        label="WPA PCAP",
        script_name="scripts/pcap2john.py",
        binary_name="bin/wpapcap2john.exe",
        source_name="sources/wpapcap2john.c",
        suffixes=(".cap", ".pcap", ".pcapng", ".ivs", ".ivs2"),
        runner=SCRIPT_ONLY_RUNNER,
        status="script_hashcat_uses_capture_file",
        notes="Python script exists upstream, but it needs scapy/dpkt and hashcat uses capture formats directly rather than John $WPAPSK$ text.",
    ),
    JohnConverter(
        id="uaf",
        label="OpenVMS UAF",
        script_name="scripts/uaf2john.py",
        source_name="sources/uaf2john.c",
        suffixes=(".uaf",),
        runner=SCRIPT_ONLY_RUNNER,
        status="script_not_hashcat_direct",
        notes="Python script now extracts John $V$ lines from fixed-length raw SYSUAF records, but hashcat does not support this format directly.",
    ),
    JohnConverter(
        id="vncpcap",
        label="VNC PCAP",
        source_name="sources/vncpcap2john.c",
        suffixes=(),
        runner="source-only",
        status="needs_libpcap_port",
        notes="vncpcap2john.c needs a Windows libpcap/Npcap development environment and overlaps with WPA .pcap input.",
    ),
)

CONVERTERS = (OFFICE_CONVERTER, *PYTHON_CONVERTERS, *STAGED_CONVERTERS)


def converter_for_path(path: str | Path) -> JohnConverter | None:
    for converter in CONVERTERS:
        if converter.supports(path):
            return converter
    return None


def supported_suffixes() -> tuple[str, ...]:
    suffixes: list[str] = []
    for converter in CONVERTERS:
        if converter.is_ready():
            suffixes.extend(converter.suffixes)
    return tuple(sorted(set(suffixes)))


def converters_summary() -> list[dict[str, object]]:
    return [
        {
            "id": converter.id,
            "label": converter.label,
            "script_name": converter.script_name,
            "binary_name": converter.binary_name,
            "source_name": converter.source_name,
            "suffixes": list(converter.suffixes),
            "runner": converter.runner,
            "status": converter.status,
            "ready": converter.is_ready(),
            "notes": converter.notes,
        }
        for converter in CONVERTERS
    ]


def office2john_script_path() -> Path:
    return OFFICE_CONVERTER.script_path()
