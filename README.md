<p align="center">
  <img src="https://img.shields.io/badge/Architecture-AMD64%20%7C%20ARM64X%20%7C%20CHPE32-blue?style=for-the-badge&logo=windows" alt="Arch">
  <img src="https://img.shields.io/badge/Target-Windows%2011%20(21H2--24H2%2B)-0078D4?style=for-the-badge&logo=windows11" alt="Windows 11">
  <img src="https://img.shields.io/badge/Security-Zero--Disk--Tamper%20(SFC%20Immune)-success?style=for-the-badge" alt="Zero-Tamper">
  <img src="https://img.shields.io/badge/License-MIT-green?style=for-the-badge" alt="License">
  <img src="https://img.shields.io/badge/Language-Go%201.22%2B-00ADD8?style=for-the-badge&logo=go" alt="Language">
  <a href="https://github.com/AotianNeo/ChronoTrident/actions/workflows/release.yml"><img src="https://img.shields.io/github/actions/workflow/status/AotianNeo/ChronoTrident/ci.yml?style=for-the-badge&label=CI" alt="CI"></a>
  <a href="https://github.com/AotianNeo/ChronoTrident/releases/latest"><img src="https://img.shields.io/github/v/release/AotianNeo/ChronoTrident?style=for-the-badge&color=0078D4" alt="Latest Release"></a>
</p>

<h1 align="center">⚡ ChronoTrident (时序三叉戟)</h1>

<h3 align="center">The Architecture-Agnostic, Zero-Tamper Runtime Subsystem Resurrector for Windows 11 & Hybrid Silicon</h3>

<p align="center">
  <b>English</b> | <a href="README_zh.md">简体中文</a>
</p>

<p align="center">
  <img src="docs/screenshots/gui_en.png" width="560" alt="ChronoTrident Pure-Go Native Win32 GUI Installer (English)">
</p>

---

## 🌌 Manifesto & Overview

**ChronoTrident** is an avant-garde, update-proof runtime resurrection engine designed to liberate and re-animate the **Microsoft Trident (MSHTML)** engine and **Internet Explorer 11** on modern Windows operating systems (**Windows 10 SAC / Windows 11 21H2 ~ 24H2+, Canary, Dev, and Beta channels**).

Rather than resorting to fragile, destructive legacy methods—such as overwriting system PE binaries, patching files on disk, or replacing dynamic link libraries (which inevitably trip Windows Resource Protection (WRP), trigger `sfc /scannow` rollback, or collapse during monthly Patch Tuesday cumulative updates)—**ChronoTrident operates entirely at the dynamic execution boundary**.

By leveraging kernel-level **Image File Execution Options (IFEO)** and native low-level debugging telemetry (`DEBUG_ONLY_THIS_PROCESS`), ChronoTrident intercepts `iexplore.exe`, `inetcpl.cpl`, and `rundll32.exe` at the exact millisecond of process creation, seamlessly sublimating the in-memory execution state across **AMD64, ARM64/ARM64EC (ARM64X), and x86/CHPE32** architectures.

```
                    ┌────────────────────────────────────────┐
                    │       User / System Invocation         │
                    │   iexplore.exe / inetcpl.cpl / COM     │
                    └───────────────────┬────────────────────┘
                                        │
                                        ▼ (Kernel IFEO Trap)
             ┌─────────────────────────────────────────────────────┐
             │            ⚡ ChronoTrident Hyper-Engine            │
             │           (Non-Destructive Interceptor)             │
             └──────────┬───────────────────────────────┬──────────┘
                        │ Spawns Target in Debug Loop   │
                        ▼                               ▼
       ┌──────────────────────────────────┐   ┌──────────────────────────────────┐
       │   Code Path Neutralization       │   │   Data Path State Overrides      │
       │  • BypassThunkTo64BitFrame (WoA) │   │  • g_InitOnceIsStandaloneIE = 2  │
       │  • OpenInEdge Heuristics NOP     │   │  • g_fIsStandaloneIEDisabled = 0 │
       │  • GeneralPageDialogProc Unhide  │   │  • g_fIsSBEEnabled = 0           │
       └──────────────────────────────────┘   └──────────────────────────────────┘
                        │                               │
                        └───────────────┬───────────────┘
                                        ▼
             ┌─────────────────────────────────────────────────────┐
             │       Native Trident Engine Unleashed (100% OK)     │
             │   No Edge BHO • No Redirect Loop • SFC Untouched    │
             └─────────────────────────────────────────────────────┘
```

---

## ⚡ Core Breakthroughs & Capabilities

### 1. Zero-Disk-Modification (SFC & WRP Compliant)
- Never modifies a single byte on the physical disk for system binaries (`ieframe.dll`, `inetcpl.cpl`, `iexplore.exe`).
- Fully immune to **Windows Resource Protection (WRP)**, **System File Checker (SFC)**, and **TrustedInstaller** permission locks.
- Survives all **Windows Cumulative Updates (LCU)** seamlessly without re-patching.

### 2. Universal Hybrid Architecture Support
- **AMD64 (x86_64 Native)**: Intel / AMD 64-bit systems.
- **ARM64 / ARM64EC (Hybrid ARM64X)**: Native execution on Qualcomm Snapdragon X Elite, Microsoft SQ series, and Apple Silicon under Parallels Desktop / VMware Fusion.
- **CHPE32 / x86 WOW64**: Compiled Hybrid Portable Executables on Windows on ARM (WoA).

### 3. Resolution of the WoA "Infinite Thunk Loop"
- In Windows on ARM (WoA), 32-bit `iexplore.exe` invokes `GetNativeSystemInfo` under the x86 WOW64 emulation layer. Due to an internal kernel quirk, the API returns `PROCESSOR_ARCHITECTURE_AMD64` (9) instead of `PROCESSOR_ARCHITECTURE_ARM64` (12).
- This triggers a misrouted 64-bit frame redirection (`ThunkTo64BitFrame`), resulting in a recursive process spawn storm.
- ChronoTrident dynamically locates and mutates the conditional branch `cmp word ptr [esp+0x9c], 0x0c` into `nop; jmp`, terminating the recursive loop.

### 4. Code & Data Dual-Interlock (Bypassing XTA JIT Cache)
- Modern Windows on ARM translates x86 instructions via the **XTA (x86-to-ARM64) JIT Execution Engine** (`xtajitse.dll`), which caches translated blocks.
- ChronoTrident applies a dual-interlock technique: it patches both code entry points and un-JITted runtime synchronization variables in the `.data` section:
  - `g_InitOnceIsStandaloneIEDisabled = 2` (InitOnce Completed)
  - `g_fIsStandaloneIEDisabled = 0` (IE Is Enabled)
  - `g_InitOnceIsSBEEnabled = 2` (SBE Init Completed)
  - `g_fIsSBEEnabled = 0` (Small Browser Experience Disabled)
  - `g_IconsVisible = 1` & `g_ShowIconsCommand = 1`

### 5. Quad-Tier Edge BHO & Installer Policy Gate Neutralization
- Disarms the Edge redirector Browser Helper Object (`ie_to_edge_bho.dll`, CLSID `{1FD49718-1D00-4B19-AF5F-070AF6D5D54C}`).
- Unlocks Microsoft Edge's undocumented **4-key FCK policy gate** (`HKLM\SOFTWARE\Microsoft\Internet Explorer\Main\FeatureControl\FEATURE_BYPASS_SBE_D14030E5D684`), without which Edge's `Installer\setup.exe` silently ignores `RedirectSitesFromInternetExplorerPreventBHOInstall = 1` on updates and `ie_to_edge_bho.dll` ignores `RedirectSitesFromInternetExplorerRedirectMode = 0` on Win10 20H2~22H2 and Windows 11.
- Enforces enterprise Group Policy lockdowns:
  - `RedirectSitesFromInternetExplorerRedirectMode = 0` (Never redirect)
  - `RedirectSitesFromInternetExplorerPreventBHOInstall = 1` (Suppress re-installation across Edge updates)
- Silences initial setup and telemetry dialogs (`DisableFirstRunCustomize = 1`, `NoBrowserBars = 1`).

### 6. Control Panel Homepage UI Revivification
- Restores the hidden Homepage address inputs and button groups inside `inetcpl.cpl` (`GeneralPageDialogProc`) by overriding the runtime visibility state flags.

---

## 🛠️ Installation & Quick Start

ChronoTrident is packaged as a single, zero-dependency, zero-CGO native executable compiled in Go (~2.3 MB) that embeds both the **Pure-Go Native Win32 GUI Installer** and the **IFEO Runtime Engine / CLI**.

### 🖥️ Native Pure-Go GUI Installer (Recommended)

Download the precompiled binary for your architecture from [GitHub Releases](https://github.com/AotianNeo/ChronoTrident/releases/latest):
- **`chronotrident_amd64.exe`** — Intel / AMD 64-bit Windows
- **`chronotrident_arm64.exe`** — Windows on ARM (Snapdragon X / SQ / Apple Silicon VM)

Simply **double-click the executable** to launch the built-in Win32 Fluent GUI Installer & Control Center:
- **Zero External Dependencies**: Pure Go calling native Win32 (`user32`, `gdi32`, `comctl32`, `dwmapi`), Per-Monitor V2 High-DPI crisp rendering, and automatic Windows 11 Light/Dark theme adaptation.
- **Bilingual UI (`中文` / `EN`)**: Auto-detects Windows locale with instant one-click switching.
- **Live Kernel Telemetry**: Inspects OS build, architecture, privilege status, IFEO hooks, Edge BHO presence, and `PROTECTEDMODE64` restoration in real time.
- **Automatic UAC Elevation**: Standard users can inspect status and run PE signature self-checks immediately; clicking **Install** or **Uninstall** seamlessly elevates via UAC and executes automatically.
- **Concurrent PE Signature Self-Check**: One-click multi-goroutine scan verifying live RVAs across `ieframe.dll`, `inetcpl.cpl`, and WoA `iexplore.exe`.
- **Adaptive Dual-Engine Strategy**:
  - **Windows 10 (x64 / x86)**: Dynamically probes `iertutil.dll` & `ieframe.dll` for Microsoft's built-in `FEATURE_BYPASS_SBE_FDD5E421` GUID (`{FDD5E421-3BB0-4119-B0EF-F7DE2C1C93E7}`). When supported, defaults to **Native Registry-Only Zero-Hook Mode** (no IFEO debugger keys, no binary copied to `ProgramData`, zero process overhead, full Edge BHO neutralization & `inetcpl.cpl` homepage restoration), with an optional checkbox to force IFEO if desired.
  - **Windows 11 / Windows on ARM / Future Win10 ESU (without FCK)**: Automatically engages the **IFEO Zero-Tamper Dynamic Runtime Interceptor**.
- **64-bit EPM Control**: Automatically restores the hidden `"Enable 64-bit processes for Enhanced Protected Mode*"` checkbox (`inetcpl.cpl,-4755`) in Internet Options and lets you toggle `Isolation64Bit` safely.

| English UI | 简体中文界面 |
| :---: | :---: |
| <img src="docs/screenshots/gui_en.png" width="420" alt="ChronoTrident GUI English"> | <img src="docs/screenshots/gui_zh.png" width="420" alt="ChronoTrident GUI Chinese"> |

### 🚀 CLI One-Click Install (Admin Privileges Required)

Open an elevated Command Prompt or PowerShell (`Run as Administrator`):

```cmd
:: Smart Auto Install (Win10 x64: Native Registry-Only; Win11/WoA: IFEO + Control Panel)
chronotrident.exe --install

:: Or explicitly force IFEO runtime debugger hook on any Windows 10/11 system
chronotrident.exe --install-ifeo --with-cpl

:: Or explicitly apply Win10 Native Registry-Only mode (zero IFEO, no EXE deployed)
chronotrident.exe --install-registry
```

*That's it!* ChronoTrident will automatically:
1. On **Windows 10 x64/x86** (with verified `FEATURE_BYPASS_SBE_FDD5E421`): enable both 64-bit & WOW6432Node FCK keys with zero IFEO hooks and zero background processes.
2. On **Windows 11 / Windows on ARM** (or `--install-ifeo`): copy itself to `C:\ProgramData\ChronoTrident\chronotrident.exe` (supporting atomic in-place upgrades even while IE is running) and register IFEO Debugger keys for `iexplore.exe`, `rundll32.exe`, and `control.exe`.
3. Configure Edge anti-redirection policies and neutralize the Edge BHO keys.
4. Restore the missing `PROTECTEDMODE64` checkbox in Internet Options.
5. Generate an official Internet Explorer shortcut on the Public Desktop.

### 🧹 Non-Destructive Uninstall

To completely revert the system to its initial state without leaving any residue (removes both IFEO hooks and Win10 FCK keys):

```cmd
chronotrident.exe --uninstall
```

---

## 🔍 Advanced Diagnostics & Tooling

### Heuristic Binary Inspection Mode (`--scan`)

Inspect any system binary for live patch targets, Relative Virtual Addresses (RVAs), and architecture signatures without modifying anything:

```cmd
chronotrident.exe --scan C:\Windows\System32\ieframe.dll C:\Windows\System32\inetcpl.cpl
```

Example Output:
```text
[*] Scanning: C:\Windows\System32\ieframe.dll
  [+] StandaloneIE_InitOnceDirect        | VA: 0x1802E8A10 | RVA: 0x02E8A10 | Orig: 488D0D123456 | Patch: C705...
  [+] SBE_InitOnceDirect                 | VA: 0x1802E9B30 | RVA: 0x02E9B30 | Orig: 488D0D654321 | Patch: C705...
  [+] OpenInEdge_ConditionalBranch       | VA: 0x1801C2050 | RVA: 0x01C2050 | Orig: 0F85A0000000 | Patch: 90E9A0000000
```

### Standalone Offline Disk Patcher (`--patch-file`)

For research, PE analysis, or embedded systems where an offline modified binary is specifically required (automatically re-computes `PE CheckSum` via imagehlp):

```cmd
chronotrident.exe --patch-file C:\Test\ieframe.dll C:\Test\ieframe_patched.dll
```

---

## 🔬 First-Principles Deep Dive

<details>
<summary><b>1. Why does <code>iexplore.exe -Embedding</code> work natively?</b></summary>

When `iexplore.exe` is launched without arguments, its startup sequence in `wWinMain` calls `SHOpenFolderWindow` and evaluates user session states to determine whether to execute `ShouldOpenInEdge`.

If modern Edge redirection policies are detected, it invokes `ShellExecuteExW` targeting `msedge.exe` with command line arguments containing the original URL, followed immediately by `ExitProcess(0)`.

However, when passed the `-Embedding` flag (or when instantiated via COM CLSID `{0002DF01-0000-0000-C000-000000000046}`):
1. `wWinMain` identifies the process as an **ActiveX / OLE In-Place Automation Server**.
2. It completely bypasses the interactive browser window creation logic and the `ShouldOpenInEdge` redirector branch.
3. It hands off execution directly to `CIEFrameServer::Register()` and initializes the message loop.
ChronoTrident guarantees that both normal user shell clicks and automated COM requests execute cleanly without invoking Edge.
</details>

<details>
<summary><b>2. The WoA WOW64 Architecture Discrepancy</b></summary>

On Windows on ARM (WoA), 32-bit `iexplore.exe` contains the following architecture validation routine:
```asm
call    ds:__imp__GetNativeSystemInfo
cmp     word ptr [esp+9Ch], 0Ch    ; 0x0C == PROCESSOR_ARCHITECTURE_ARM64
je      short loc_Continue32Bit
call    ThunkTo64BitFrame          ; Delegates to 64-bit iexplore.exe
```
Under x86 WOW64 on Windows 11 WoA, `GetNativeSystemInfo` populates the architecture word with `0x0009` (`PROCESSOR_ARCHITECTURE_AMD64`) due to the unified 64-bit translation harness. The comparison fails, invoking `ThunkTo64BitFrame`. The 64-bit instance inspects its launch arguments and attempts to delegate back down, resulting in an infinite recursion storm.

ChronoTrident replaces the branch instruction `0F 84` (`je`) with `90 E9` (`nop; jmp`), permanently locking execution in the valid frame.
</details>

<details>
<summary><b>3. Why Pattern Matching Survives Windows Updates</b></summary>

Rather than using fragile fixed offsets, ChronoTrident uses **Domain Invariant Signatures**:
1. **Instruction Semantics over Hardcoded Addresses**: Memory patterns match the opcode layout (`48 8D 0D` - `lea rcx, [rip+offset]`) and immediate constants rather than absolute pointers.
2. **Anchor & Back-Walk Engine**: We locate unambiguous strings and GUID literals (e.g. `CLSID_InternetExplorer`, `"Standalone"`), then walk back through the function prologue to resolve the target dispatch table.
3. **PE Section Boundary Verification**: All computed pointers are mathematically verified against `.text` and `.data` Virtual Address ranges extracted dynamically from the PE Header.
</details>

<details>
<summary><b>4. Why Edge BHO Keeps Returning (and the Win10 Pure-Registry Dual-FCK Discovery)</b></summary>

Reverse engineering both Windows 10 (`ieframe.dll` / `inetcpl.cpl` / `iertutil.dll`) and Microsoft Edge (`ie_to_edge_bho.dll` / `Installer\setup.exe`) reveals **two separate hidden `FEATURE_BYPASS_SBE_*` mechanisms**:

1. **Windows 10 OS-Level Bypass (`FEATURE_BYPASS_SBE_FDD5E421`)**:
   - Checked by Windows 10 `ieframe.dll` (`SBEUtil::InitOnceIsSBEEnabled` and `LaunchEdgeUtil::InitOnceIsStandaloneIEDisabled`) and `inetcpl.cpl` (`HideIEOnlySettings`).
   - Completely stripped from Windows 11 (`22621+` / `26100+` / `28000+`).
2. **Edge Installer & BHO Policy Gate (`FEATURE_BYPASS_SBE_D14030E5D684` / `C024E5C43112` / `08A97D41B2F8` / `73CACB760290`)**:
   - Both `Installer\setup.exe` (`Microsoft.Setup.Install.IEFCKExceptionSet`) and `ie_to_edge_bho.dll` check whether **at least one** of these 4 empty keys exists in 64-bit `HKLM\SOFTWARE\Microsoft\Internet Explorer\Main\FeatureControl\`.
   - On Windows 10 20H2~22H2 (Home/Pro/Enterprise) and all Windows 11 builds, **without one of these 4 keys**:
     - `setup.exe` ignores `RedirectSitesFromInternetExplorerPreventBHOInstall = 1` and silently reinstalls the BHO on every Edge update.
     - `ie_to_edge_bho.dll` ignores `RedirectSitesFromInternetExplorerRedirectMode = 0`.
   - With `FEATURE_BYPASS_SBE_D14030E5D684` present alongside `RedirectMode = 0` and `PreventBHOInstall = 1`, Edge updates stop reinstalling the BHO permanently, and even an enabled BHO stays 100% silent with zero upsell banners.
</details>

---

## 🏗️ Architecture Matrix

| Platform / Architecture | Code Target | In-Memory Patch Strategy | Verification Status |
| :--- | :--- | :--- | :---: |
| **x86_64 / AMD64** | `ieframe.dll`, `inetcpl.cpl` | IFEO Interception + RIP Relative Opcode Override | ✅ **Verified (Win11 24H2)** |
| **ARM64 / ARM64EC** | `ieframe.dll` (ARM64X) | PC-Relative ADRP/LDR Literal Pool Mutation | ✅ **Verified (Win11 24H2 WoA)** |
| **CHPE32 / x86** | `iexplore.exe` | Thunk Bypass (`90 E9`) + `.data` State Interlock | ✅ **Verified (Win11 24H2 WoA)** |

---

## 💻 Building from Source & Automated Releases

ChronoTrident has zero CGO dependencies and compiles natively from macOS, Linux, or Windows using only the standard Go compiler (including a pure-Go PE resource generator in `tools/genrsrc` that embeds multi-resolution icons, ComCtl v6 / Per-Monitor V2 DPI manifest, and `VS_VERSION_INFO`):

```bash
# Clone the repository
git clone https://github.com/AotianNeo/ChronoTrident.git
cd ChronoTrident

# Generate Windows .syso PE resources (Icon + Manifest + VersionInfo)
go generate ./...

# Compile for Windows x64 (AMD64)
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w -H=windowsgui" -o bin/chronotrident_amd64.exe .

# Compile for Windows on ARM (ARM64)
CGO_ENABLED=0 GOOS=windows GOARCH=arm64 go build -trimpath -ldflags="-s -w -H=windowsgui" -o bin/chronotrident_arm64.exe .
```

### Automated GitHub Actions Release Pipeline
- **CI (`.github/workflows/ci.yml`)**: Runs unit tests, cross-architecture `go vet`, pure-Go resource generation, binary builds, and PE `.rsrc` integrity checks on every push and pull request.
- **Release (`.github/workflows/release.yml`)**: Pushing any semantic version tag (e.g. `git tag v1.1.0 && git push origin v1.1.0`) or triggering manual `workflow_dispatch` automatically builds `chronotrident_amd64.exe`, `chronotrident_arm64.exe`, portable zip archives, and `SHA256SUMS.txt`, and publishes a GitHub Release.

---

## ⚖️ License & Ethical Declaration

This project is licensed under the [MIT License](LICENSE).

**Disclaimer**: ChronoTrident is intended for backwards compatibility research, digital preservation, industrial SCADA/ERP legacy maintenance, and reverse engineering research. All product names, logos, and brands are property of their respective owners. Microsoft, Windows, and Internet Explorer are trademarks of the Microsoft group of companies.
