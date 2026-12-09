<p align="center">
  <img src="https://img.shields.io/badge/架构支持-AMD64%20%7C%20ARM64X%20%7C%20CHPE32-blue?style=for-the-badge&logo=windows" alt="Arch">
  <img src="https://img.shields.io/badge/目标系统-Win10%20%7C%20Win11%20(20H2--24H2%2B)-0078D4?style=for-the-badge&logo=windows11" alt="Windows">
  <img src="https://img.shields.io/badge/策略-按需最小注入%20%7C%20零常驻-success?style=for-the-badge" alt="Minimal-Injection">
  <img src="https://img.shields.io/badge/开源协议-MIT-green?style=for-the-badge" alt="License">
  <a href="https://github.com/AotianNeo/ChronoTrident/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/AotianNeo/ChronoTrident/ci.yml?style=for-the-badge&label=CI" alt="CI"></a>
  <a href="https://github.com/AotianNeo/ChronoTrident/releases/latest"><img src="https://img.shields.io/github/v/release/AotianNeo/ChronoTrident?style=for-the-badge&color=0078D4" alt="Latest Release"></a>
</p>

<h1 align="center">⚡ ChronoTrident (时序三叉戟)</h1>

<h3 align="center">极简·按需最小注入·零磁盘篡改的 Windows 10/11 &amp; WoA 原生 IE11 复活工具</h3>

<p align="center">
  <a href="README.md">English</a> | <b>简体中文</b>
</p>

---

## 核心理念：能用隐藏注册表解决的绝不注入，必须注入的补完即脱钩

**ChronoTrident v2.0** 彻底砍掉了冗余 GUI、离线磁盘修补与后台常驻调试循环，精简为核心双文件（`main.go` + `locate.go`），严格遵循**按需最小注入、绝不篡改命令行参数**的工程原则：

| 生效层级 | 是否修改目标内存 | 实现机制 |
| :--- | :--- | :--- |
| **Edge BHO 与更新防回弹**（Win10 / Win11 / WoA 全平台） | **0 注入** | 纯注册表：在 64 位 HKLM 写入微软未公开的策略门禁键 `FEATURE_BYPASS_SBE_D14030E5D684`，解锁 `RedirectSitesFromInternetExplorerRedirectMode = 0` 与 `PreventBHOInstall = 1`（防止 Edge 更新重装 BHO），并清除双架构 BHO CLSID 项。 |
| **Windows 10（SAC 20H2~22H2 与 LTSC 2019/2021）** | **0 注入、0 IFEO、0 落盘文件** | 自动检测 `FEATURE_BYPASS_SBE_FDD5E421` 支持（或 LTSC 无 `InitOnceIsSBEEnabled`），写入双架构 HKLM 旁路键后清理所有残留 IFEO 直接退出；**运行一次后即可删掉程序本体**。 |
| **Win11 / WoA 非 `inetcpl` 的 `rundll32.exe` / `control.exe`** | **0 内存修改、0 调试循环** | 首条指令执行前通过 `CREATE_SUSPENDED \| DEBUG_ONLY_THIS_PROCESS` → `DebugActiveProcessStop` → `ResumeThread` 原样命令行瞬时脱钩放行，零开销。 |
| **Win11 / WoA 的 `iexplore.exe` 与 `inetcpl.cpl`** | **仅此处按需热补 + 补完即脱钩** | 因微软已从 Win11 `ieframe.dll` 物理删除 `FDD5E421`，ChronoTrident 在**一字不改原始命令行**的前提下，仅在 `ieframe.dll` / `inetcpl.cpl` 加载瞬间写入最小几字节补丁，随后**立刻调用 `DebugActiveProcessStop` 脱钩退出**（任务管理器 **0 驻留**，子进程 `PEB.BeingDebugged = 0`）。 |

---

## 核心特性

1. **零磁盘篡改（SFC / WRP 免疫）**：不修改磁盘上任何系统 DLL/EXE，无惧每月累积更新（LCU）。
2. **严格保持原始命令行**：绝不拼接 `-Embedding` 或改写用户、快捷方式与网银客户端传入的 URL。
3. **补完即脱钩（零常驻 & 对网银控件友好）**：即便在 Win11 / WoA 走按需热补路径，目标模块加载修补完毕后即刻脱钩退出，不留常驻调试器进程，也不留 `BeingDebugged = 1` 触发反调试拦截。
4. **全架构特征码覆盖**：基于指令语义与交叉引用动态定位，全面兼容 **AMD64**、**ARM64 / ARM64EC（ARM64X 混合 PE）** 及 **x86 / CHPE32**（含 WoA `ThunkTo64BitFrame` 无限循环消除与 XTA JIT `.data` 双重互锁）。
5. **恢复 64 位增强保护模式开关**：自动找回 Internet 选项高级页中被隐藏的“针对增强保护模式启用 64 位进程*”（`inetcpl.cpl,-4755`）。

---

## 快速使用

从 [GitHub Releases](https://github.com/AotianNeo/ChronoTrident/releases/latest) 下载对应架构版本（Intel/AMD 选 `chronotrident_amd64.exe`，Windows on ARM 选 `chronotrident_arm64.exe`）：

- **直接双击运行**：自动弹出 UAC 提权并按当前系统选择最优模式（Win10 自动纯注册表 0 注入；Win11/WoA 自动纯注册表封 Edge + 补完即脱钩热补）。
- **命令行用法（管理员终端）**：
  ```powershell
  # 智能安装（推荐）
  .\chronotrident_amd64.exe

  # Win11/WoA 下如无需恢复控制面板 Internet 选项，可跳过 rundll32/control 挂钩
  .\chronotrident_amd64.exe --no-cpl

  # 强制启用 IFEO 补完即脱钩模式（Win10 可选）
  .\chronotrident_amd64.exe --force-ifeo

  # 一键彻底卸载还原
  .\chronotrident_amd64.exe --uninstall
  ```

---

## 从源码编译

需要 Go 1.24+（零 CGO，支持在 macOS / Linux / Windows 一键交叉编译）：

```bash
go test -v ./...
go run ./tools/genrsrc -version v2.0.0 -out .

# Windows AMD64
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w -H=windowsgui" -o chronotrident_amd64.exe .

# Windows ARM64 (WoA)
CGO_ENABLED=0 GOOS=windows GOARCH=arm64 go build -trimpath -ldflags="-s -w -H=windowsgui" -o chronotrident_arm64.exe .
```

---

## 开源协议

MIT License — 详见 [LICENSE](LICENSE)。
