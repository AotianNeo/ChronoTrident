<p align="center">
  <img src="https://img.shields.io/badge/Architecture-AMD64%20%7C%20ARM64X%20%7C%20CHPE32-blue?style=for-the-badge&logo=windows" alt="Arch">
  <img src="https://img.shields.io/badge/Target-Win10%20%7C%20Win11%20(20H2--24H2%2B)-0078D4?style=for-the-badge&logo=windows11" alt="Windows">
  <img src="https://img.shields.io/badge/Strategy-Minimal--Injection%20%7C%200--Resident-success?style=for-the-badge" alt="Minimal-Injection">
  <img src="https://img.shields.io/badge/License-MIT-green?style=for-the-badge" alt="License">
  <a href="https://github.com/AotianNeo/ChronoTrident/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/AotianNeo/ChronoTrident/ci.yml?style=for-the-badge&label=CI" alt="CI"></a>
  <a href="https://github.com/AotianNeo/ChronoTrident/releases/latest"><img src="https://img.shields.io/github/v/release/AotianNeo/ChronoTrident?style=for-the-badge&color=0078D4" alt="Latest Release"></a>
</p>

<h1 align="center">⚡ ChronoTrident</h1>

<h3 align="center">Minimal-Injection, Zero-Disk-Tamper IE11 Resurrector for Windows 10/11 &amp; Hybrid Silicon (AMD64 / ARM64X / CHPE32)</h3>

<p align="center">
  <b>English</b> | <a href="README_zh.md">简体中文</a>
</p>

---

## Core Design: Inject Only When Strictly Necessary

**ChronoTrident v2.0** strips away all GUI bloat, disk-file patching, and resident debugger overhead, reducing the entire engine to two pure-Go files (`main.go` + `locate.go`) built on a strict **minimal-injection** principle:

| Target Layer | Injection / Memory Writes | Mechanism |
| :--- | :--- | :--- |
| **Edge BHO & Update Defense** (All Windows 10 / 11 / WoA) | **Zero Injection** | Pure registry: creates Microsoft's undocumented 64-bit HKLM gate `FEATURE_BYPASS_SBE_D14030E5D684`, unlocking `RedirectSitesFromInternetExplorerRedirectMode=0` and `PreventBHOInstall=1` across Edge updates, and removes dual-arch BHO CLSID registrations. |
| **Windows 10 (SAC 20H2~22H2 & LTSC 2019/2021)** | **Zero Injection, Zero IFEO, Zero Files Left on Disk** | Detects `FEATURE_BYPASS_SBE_FDD5E421` support (or LTSC without `InitOnceIsSBEEnabled`), writes the dual-arch HKLM bypass keys, cleans up any IFEO hooks, and exits. You can delete the `.exe` immediately after running it once. |
| **Win11 / WoA Non-`inetcpl` `rundll32.exe` / `control.exe`** | **Zero Memory Writes, Zero Debug Loop** | Instant passthrough via `CREATE_SUSPENDED \| DEBUG_ONLY_THIS_PROCESS` → `DebugActiveProcessStop` → `ResumeThread` before the first user instruction runs. Command line is preserved verbatim. |
| **Win11 / WoA `iexplore.exe` & `inetcpl.cpl`** | **Surgical In-Memory Patch + Immediate Detach** | Microsoft physically stripped `FEATURE_BYPASS_SBE_FDD5E421` from Win11 `ieframe.dll`. ChronoTrident preserves the **exact original command line** (no `-Embedding` URL hacks), patches only the required entry points upon `LOAD_DLL_DEBUG_EVENT`, and **immediately calls `DebugActiveProcessStop` and exits** (`0` resident process, `PEB.BeingDebugged = 0`). |

---

## Key Capabilities

1. **Zero Disk Modification (WRP & SFC Immune)**: Never alters `ieframe.dll`, `inetcpl.cpl`, or `iexplore.exe` on disk; survives Patch Tuesday cumulative updates without re-patching.
2. **Untouched Command Lines**: Never appends `-Embedding` or alters URLs/anchors passed by users, shortcuts, or enterprise/banking clients.
3. **Zero Resident Process & Anti-Debug Friendly**: Even on Windows 11 / WoA where minimal runtime patching is required, ChronoTrident detaches via `DebugActiveProcessStop` milliseconds after `ieframe.dll` / `inetcpl.cpl` loads — leaving zero background process and `PEB.BeingDebugged == 0`.
4. **Universal Silicon Coverage**: Cross-version semantic locator verified across **AMD64**, **ARM64 / ARM64EC (Hybrid ARM64X)**, and **x86 / CHPE32** (including WoA `ThunkTo64BitFrame` infinite-loop elimination and `.data` InitOnce state sync for XTA JIT).
5. **Restores Hidden 64-Bit EPM Toggle**: Re-exposes *Enable 64-bit processes for Enhanced Protected Mode* (`inetcpl.cpl,-4755`) in Internet Options.

---

## Quick Start

Download `chronotrident_amd64.exe` (Intel/AMD) or `chronotrident_arm64.exe` (Windows on ARM) from [GitHub Releases](https://github.com/AotianNeo/ChronoTrident/releases/latest):

- **Double-click**: Automatically requests UAC elevation and applies the optimal mode for your OS (Win10 = Registry-Only; Win11/WoA = Registry Edge Block + Patch-and-Detach).
- **CLI (Elevated Terminal)**:
  ```powershell
  # Smart auto-install (recommended)
  .\chronotrident_amd64.exe

  # Win11/WoA: skip rundll32.exe / control.exe Control Panel interception
  .\chronotrident_amd64.exe --no-cpl

  # Force IFEO patch-and-detach mode (optional on Win10)
  .\chronotrident_amd64.exe --force-ifeo

  # Cleanly uninstall & revert all changes
  .\chronotrident_amd64.exe --uninstall
  ```

---

## Build from Source

Requires Go 1.24+ (zero CGO, cross-compiles from macOS / Linux / Windows):

```bash
go test -v ./...
go run ./tools/genrsrc -version v2.0.0 -out .

# Windows AMD64
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w -H=windowsgui" -o chronotrident_amd64.exe .

# Windows ARM64 (WoA)
CGO_ENABLED=0 GOOS=windows GOARCH=arm64 go build -trimpath -ldflags="-s -w -H=windowsgui" -o chronotrident_arm64.exe .
```

---

## License

MIT License — see [LICENSE](LICENSE).
