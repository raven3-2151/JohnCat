param(
    [string]$JohnSrc = "",
    [string]$Gcc = "gcc",
    [switch]$NoStrip
)

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ProjectRoot = Split-Path -Parent $ScriptDir
$SourcesDir = Join-Path $ScriptDir "sources"
$BinDir = Join-Path $ScriptDir "bin"
$BuildDir = Join-Path $ProjectRoot "build\john-converter-build"
$IncludeDir = Join-Path $BuildDir "include"
$WrapperDir = Join-Path $BuildDir "wrappers"

function Write-Step {
    param([string]$Message)
    Write-Host ""
    Write-Host "==> $Message" -ForegroundColor Cyan
}

function Write-GeneratedFile {
    param([string]$Path, [string]$Content)
    $Content | Set-Content -Path $Path -Encoding ASCII
}

function Assert-Path {
    param([string]$Path, [string]$Message)
    if (-not (Test-Path $Path)) {
        throw "$Message`: $Path"
    }
}

function Resolve-ExecutablePath {
    param([string]$Value, [string]$Message)

    if (Test-Path $Value) {
        return (Resolve-Path -LiteralPath $Value).Path
    }

    $command = Get-Command $Value -ErrorAction SilentlyContinue
    if ($command -and $command.Path) {
        return $command.Path
    }

    throw "$Message`: $Value"
}

if (-not $JohnSrc) {
    $JohnSrc = $env:JOHN_JUMBO_SRC
}

if (-not $JohnSrc) {
    throw "JohnSrc was not provided. Pass -JohnSrc or set the JOHN_JUMBO_SRC environment variable to the John Jumbo src directory."
}

$Gcc = Resolve-ExecutablePath -Value $Gcc -Message "gcc was not found"
Assert-Path $JohnSrc "John Jumbo src directory was not found"
Assert-Path (Join-Path $JohnSrc "x86-any.h") "John Jumbo architecture header was not found"

New-Item -ItemType Directory -Force -Path $BuildDir, $IncludeDir, $WrapperDir, $BinDir | Out-Null
Copy-Item -LiteralPath (Join-Path $JohnSrc "x86-any.h") -Destination (Join-Path $IncludeDir "arch.h") -Force

Write-GeneratedFile (Join-Path $IncludeDir "autoconfig.h") @'
#ifndef JOHNCAT_STANDALONE_AUTOCONFIG_H
#define JOHNCAT_STANDALONE_AUTOCONFIG_H
#define AC_BUILT 0
#define HAVE_LIMITS_H 1
#define HAVE_SYS_TYPES_H 1
#define HAVE_UNISTD_H 1
#define HAVE_STRING_H 1
#define HAVE_STRINGS_H 0
#define STRING_WITH_STRINGS 0
#define HAVE_INTTYPES_H 1
#define SIZEOF_LONG 4
#define SIZEOF_OFF_T 4
#define HAVE_FSEEK64 0
#define HAVE_FSEEKO64 1
#define HAVE_FSEEKO 0
#define HAVE_LSEEK64 0
#define HAVE_LSEEK 0
#define HAVE_FTELL64 0
#define HAVE_FTELLO64 1
#define HAVE_FTELLO 0
#define HAVE_FOPEN64 0
#define HAVE__FOPEN64 0
#define HAVE_MEMMEM 0
#define HAVE___MINGW_ALIGNED_MALLOC 1
#define HAVE_LIBZ 0
#define HAVE_LIBBZ2 0
#define TIME_WITH_SYS_TIME 0
#define HAVE_SYS_TIME_H 0
#define HAVE_STRUCT_TM_TM_ZONE 0
#define HAVE_TZNAME 1
#define HAVE_UNIXLIB_LOCAL_H 0
#endif
'@

Write-GeneratedFile (Join-Path $WrapperDir "rar2john_main.c") @'
extern int rar2john(int argc, char **argv);
int main(int argc, char **argv) { return rar2john(argc, argv); }
'@

Write-GeneratedFile (Join-Path $WrapperDir "zip2john_main.c") @'
extern int zip2john(int argc, char **argv);
int main(int argc, char **argv) { return zip2john(argc, argv); }
'@

Write-GeneratedFile (Join-Path $WrapperDir "gpg2john_main.c") @'
extern int gpg2john(int argc, char **argv);
int main(int argc, char **argv) { return gpg2john(argc, argv); }
'@

$Stubs = Join-Path $BuildDir "johncat_stubs.c"
Write-GeneratedFile $Stubs @'
#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void *opt_tri_negated = "* prefixed with no- *";
void *opt_tri_noparam = "* no param given *";

void log_event(const char *format, ...) { (void)format; }
void log_done(void) {}

void real_error(const char *file, int line)
{
    fprintf(stderr, "fatal converter error at %s:%d\n", file, line);
    exit(EXIT_FAILURE);
}

void real_error_msg(const char *file, int line, const char *format, ...)
{
    va_list args;
    fprintf(stderr, "fatal converter error at %s:%d: ", file, line);
    va_start(args, format);
    vfprintf(stderr, format, args);
    va_end(args);
    fputc('\n', stderr);
    exit(EXIT_FAILURE);
}

void real_pexit(const char *file, int line, const char *format, ...)
{
    va_list args;
    fprintf(stderr, "fatal converter error at %s:%d: ", file, line);
    va_start(args, format);
    vfprintf(stderr, format, args);
    va_end(args);
    fprintf(stderr, ": %s\n", strerror(errno));
    exit(EXIT_FAILURE);
}

char *fgetl(char *s, int size, FILE *stream)
{
    char *ret = fgets(s, size, stream);
    size_t len;
    int ch;
    if (!ret)
        return NULL;
    len = strlen(s);
    while (len && (s[len - 1] == '\n' || s[len - 1] == '\r'))
        s[--len] = '\0';
    if (len == (size_t)size - 1 && s[len - 1] != '\n')
        while ((ch = fgetc(stream)) != EOF && ch != '\n') {}
    return ret;
}

char *fgetll(char *s, size_t size, FILE *stream)
{
    if (size > (size_t)INT_MAX)
        size = (size_t)INT_MAX;
    return fgetl(s, (int)size, stream);
}

char *strtokm(char *s1, const char *delimit)
{
    static char *next;
    char *start;
    if (s1)
        next = s1;
    if (!next)
        return NULL;
    start = next + strspn(next, delimit);
    if (!*start) {
        next = NULL;
        return NULL;
    }
    next = start + strcspn(start, delimit);
    if (*next)
        *next++ = '\0';
    else
        next = NULL;
    return start;
}
'@

$UnicodeMin = Join-Path $BuildDir "unicode_min.c"
Write-GeneratedFile $UnicodeMin @'
#include "unicode.h"

unsigned int strlen16(const UTF16 *str)
{
    unsigned int len = 0;
    while (str && str[len])
        len++;
    return len;
}

UTF8 *utf16_to_utf8_r(UTF8 *dst, int dst_len, const UTF16 *src)
{
    int out = 0;
    if (!dst || dst_len <= 0)
        return dst;
    while (src && *src && out < dst_len - 1) {
        unsigned int ch = *src++;
        if (ch < 0x80) {
            dst[out++] = (UTF8)ch;
        } else if (ch < 0x800 && out < dst_len - 2) {
            dst[out++] = (UTF8)(0xc0 | (ch >> 6));
            dst[out++] = (UTF8)(0x80 | (ch & 0x3f));
        } else if (out < dst_len - 3) {
            dst[out++] = (UTF8)(0xe0 | (ch >> 12));
            dst[out++] = (UTF8)(0x80 | ((ch >> 6) & 0x3f));
            dst[out++] = (UTF8)(0x80 | (ch & 0x3f));
        } else {
            break;
        }
    }
    dst[out] = '\0';
    return dst;
}
'@

$CommonFlags = @(
    "-DAC_BUILT=0",
    "-DHAVE_FSEEKO64=1",
    "-DHAVE_FTELLO64=1",
    "-DHAVE___MINGW_ALIGNED_MALLOC=1",
    "-D__USE_MINGW_ANSI_STDIO=1",
    "-include", "malloc.h",
    "-Wall",
    "-O2",
    "-I", $IncludeDir,
    "-I", $SourcesDir,
    "-I", $JohnSrc
)

$Targets = @(
    @{
        Name = "dmg2john"
        Extra = @()
        Sources = @((Join-Path $SourcesDir "dmg2john.c"), (Join-Path $JohnSrc "jumbo.c"))
    },
    @{
        Name = "putty2john"
        Extra = @()
        Sources = @((Join-Path $SourcesDir "putty2john.c"), (Join-Path $JohnSrc "jumbo.c"))
    },
    @{
        Name = "hccap2john"
        Extra = @()
        Sources = @((Join-Path $SourcesDir "hccap2john.c"), (Join-Path $JohnSrc "common.c"), (Join-Path $JohnSrc "jumbo.c"))
    },
    @{
        Name = "wpapcap2john"
        Extra = @()
        Sources = @((Join-Path $SourcesDir "wpapcap2john.c"), (Join-Path $JohnSrc "jumbo.c"))
    },
    @{
        Name = "racf2john"
        Extra = @()
        Sources = @((Join-Path $SourcesDir "racf2john.c"), (Join-Path $JohnSrc "jumbo.c"), (Join-Path $JohnSrc "memory.c"), $Stubs)
    },
    @{
        Name = "bitlocker2john"
        Extra = @()
        Sources = @((Join-Path $SourcesDir "bitlocker2john.c"), (Join-Path $JohnSrc "jumbo.c"), (Join-Path $JohnSrc "base64_convert.c"), (Join-Path $JohnSrc "common.c"), (Join-Path $JohnSrc "memory.c"), $Stubs)
    },
    @{
        Name = "keepass2john"
        Extra = @()
        Sources = @((Join-Path $SourcesDir "keepass2john.c"), (Join-Path $JohnSrc "jumbo.c"), (Join-Path $JohnSrc "base64_convert.c"), (Join-Path $JohnSrc "common.c"), (Join-Path $JohnSrc "memory.c"), (Join-Path $JohnSrc "sha2.c"), $Stubs)
    },
    @{
        Name = "rar2john"
        Extra = @()
        Sources = @((Join-Path $WrapperDir "rar2john_main.c"), (Join-Path $SourcesDir "rar2john.c"), (Join-Path $JohnSrc "jumbo.c"), (Join-Path $JohnSrc "common.c"), (Join-Path $JohnSrc "crc32.c"), (Join-Path $JohnSrc "base64_convert.c"), (Join-Path $JohnSrc "sha2.c"), (Join-Path $JohnSrc "memory.c"), $UnicodeMin, $Stubs)
    },
    @{
        Name = "zip2john"
        Extra = @()
        Sources = @((Join-Path $WrapperDir "zip2john_main.c"), (Join-Path $SourcesDir "zip2john.c"), (Join-Path $JohnSrc "common.c"), (Join-Path $JohnSrc "jumbo.c"), (Join-Path $JohnSrc "memory.c"), (Join-Path $JohnSrc "pkzip.c"), $Stubs)
    },
    @{
        Name = "gpg2john"
        Extra = @("-D__MIC__=1")
        Sources = @((Join-Path $WrapperDir "gpg2john_main.c"), (Join-Path $SourcesDir "gpg2john.c"), (Join-Path $JohnSrc "jumbo.c"), (Join-Path $JohnSrc "memory.c"), $Stubs)
    }
)

$Failures = @()
foreach ($Target in $Targets) {
    $Name = [string]$Target.Name
    $Output = Join-Path $BinDir "$Name.exe"
    $Log = Join-Path $BuildDir "$Name.log"
    Write-Step "Building $Name.exe"
    & $Gcc @CommonFlags @($Target.Extra) @($Target.Sources) -o $Output *> $Log
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[FAILED] $Name" -ForegroundColor Red
        Get-Content -Path $Log | Select-Object -Last 40
        $Failures += $Name
        continue
    }

    if (-not $NoStrip) {
        $Strip = Join-Path (Split-Path -Parent $Gcc) "strip.exe"
        if (Test-Path $Strip) {
            & $Strip $Output
        }
    }
    Write-Host "[OK] $Output" -ForegroundColor Green
}

Write-Step "Skipped source-only converters"
Write-Host "uaf2john.c: requires OpenVMS-specific helper sources/headers."
Write-Host "vncpcap2john.c: requires a Windows libpcap/Npcap development environment."

if ($Failures.Count) {
    throw "Converter build failed for: $($Failures -join ', ')"
}

Write-Step "Built converter executables"
Get-ChildItem -Path $BinDir -Filter "*.exe" | Sort-Object Name | Select-Object Name, Length, LastWriteTime
