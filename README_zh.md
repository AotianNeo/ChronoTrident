<p align="center">
  <img src="https://img.shields.io/badge/架构支持-AMD64%20%7C%20ARM64X%20%7C%20CHPE32-blue?style=for-the-badge&logo=windows" alt="Arch">
  <img src="https://img.shields.io/badge/目标系统-Windows%2011%20(21H2--24H2%2B)-0078D4?style=for-the-badge&logo=windows11" alt="Windows 11">
  <img src="https://img.shields.io/badge/安全体系-零磁盘篡改%20(SFC%20免疫)-success?style=for-the-badge" alt="Zero-Tamper">
  <img src="https://img.shields.io/badge/开源协议-MIT-green?style=for-the-badge" alt="License">
  <img src="https://img.shields.io/badge/开发语言-Go%201.22%2B-00ADD8?style=for-the-badge&logo=go" alt="Language">
  <a href="https://github.com/AotianNeo/ChronoTrident/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/AotianNeo/ChronoTrident/ci.yml?style=for-the-badge&label=CI" alt="CI"></a>
  <a href="https://github.com/AotianNeo/ChronoTrident/releases/latest"><img src="https://img.shields.io/github/v/release/AotianNeo/ChronoTrident?style=for-the-badge&color=0078D4" alt="Latest Release"></a>
</p>

<h1 align="center">⚡ ChronoTrident (时序三叉戟)</h1>

<h3 align="center">跨架构·零磁盘篡改·Windows 11 原生 Trident 运行时超空间唤醒引擎</h3>

<p align="center">
  <a href="README.md">English</a> | <b>简体中文</b>
</p>

<p align="center">
  <img src="docs/screenshots/gui_zh.png" width="560" alt="ChronoTrident 纯 Go 原生 Win32 GUI 安装与控制中心">
</p>

---

## 🌌 项目宣言与设计理念 (Manifesto)

**ChronoTrident (时序三叉戟)** 是一项前卫且具备高抗更新能力的系统级运行时复苏引擎，专注于在现代操作系统（**Windows 10 SAC / Windows 11 21H2 ~ 24H2+，涵盖 Canary、Dev、Beta 及正式渠道**）上完整唤醒并释放被微软人为屏蔽的 **Microsoft Trident (MSHTML)** 渲染核心与 **Internet Explorer 11** 原生环境。

传统的 IE 恢复手段大多采用粗暴的磁盘篡改逻辑——例如暴力替换系统文件、覆盖 `ieframe.dll`、强改物理二进制字节。这类方案存在致命缺陷：会破坏系统的数字签名、触发 Windows 资源保护机制（WRP）、被 `sfc /scannow` 自动检测并回滚，并在微软每月的累积更新（Patch Tuesday LCU）中彻底失效。

**ChronoTrident 摒弃一切破坏性修改，从第一性原理出发，完全在动态内存边界与内核拦截层构建闭环**：
- 利用 Windows 内核原生的 **映像劫持机制 (Image File Execution Options, IFEO)**；
- 通过底层调试事件流环路 (`DEBUG_ONLY_THIS_PROCESS`) 在进程初始化的微秒级时钟内截获目标；
- 无缝覆盖 **AMD64、ARM64 / ARM64EC (ARM64X 混合架构) 以及 x86 / CHPE32**；
- 在不修改物理磁盘任何一字节的前提下，实现代码语义与数据流状态的动态升华。

```
                    ┌────────────────────────────────────────┐
                    │          用户 / 自动化业务拉起           │
                    │   iexplore.exe / inetcpl.cpl / COM     │
                    └───────────────────┬────────────────────┘
                                        │
                                        ▼ (内核级 IFEO 捕获)
             ┌─────────────────────────────────────────────────────┐
             │            ⚡ ChronoTrident 超空间引导引擎          │
             │           (Non-Destructive Interceptor)             │
             └──────────┬───────────────────────────────┬──────────┘
                        │ 以挂起/调试模式创建目标进程   │
                        ▼                               ▼
       ┌──────────────────────────────────┐   ┌──────────────────────────────────┐
       │         代码指令流动态消除        │   │         数据段运行时状态重定     │
       │  • BypassThunkTo64BitFrame (WoA) │   │  • g_InitOnceIsStandaloneIE = 2  │
       │  • OpenInEdge 启发式重定向空化   │   │  • g_fIsStandaloneIEDisabled = 0 │
       │  • GeneralPageDialogProc UI 显化 │   │  • g_fIsSBEEnabled = 0           │
       └──────────────────────────────────┘   └──────────────────────────────────┘
                        │                               │
                        └───────────────┬───────────────┘
                                        ▼
             ┌─────────────────────────────────────────────────────┐
             │       原生 Trident 引擎完美激活 (100% 畅通)         │
             │   零 Edge BHO 干扰 • 零循环重定向 • SFC/WRP 绝不报警 │
             └─────────────────────────────────────────────────────┘
```

---

## ⚡ 核心突破与技术特性

### 1. 零磁盘篡改 (Zero-Disk-Tamper)
- 对操作系统物理磁盘上的所有系统文件（`ieframe.dll`、`inetcpl.cpl`、`iexplore.exe` 等）**不作任何落盘修改**。
- 完美规避 **Windows 资源保护机制 (WRP)**、**系统文件检查器 (SFC)** 以及 **TrustedInstaller** 严格的权限防护体系。
- 具备天生抗更新属性，跨越任何版本补丁（LCU）与内部预览版大版本升级。

### 2. 全架构超融合支持 (Universal Hybrid Silicon)
- **AMD64 (x86_64 原生)**：主流 Intel 与 AMD 桌面 / 服务器 64 位平台。
- **ARM64 / ARM64EC (ARM64X 异构 PE)**：针对高通 Snapdragon X Elite、微软 SQ 系列芯片以及 Apple Silicon（在 Parallels Desktop / VMware Fusion 虚拟机下）原生支持。
- **CHPE32 / x86 WOW64**：针对 Windows on ARM (WoA) 特殊编译的 Compiled Hybrid Portable Executable 指令集。

### 3. 根治 Windows on ARM "无限 Thunk 乒乓循环" 漏洞
- 在 Windows on ARM 环境中，32 位 `iexplore.exe` 在 x86 WOW64 模拟层下调用 `GetNativeSystemInfo` 时，由于微软内核兼容性返回映射异常，返回了 `PROCESSOR_ARCHITECTURE_AMD64` (9) 而非预期的 `ARM64` (12)。
- 这一低级逻辑断裂导致程序错误跳转至 64 位委托框架 `ThunkTo64BitFrame`，进而不断递归衍生子进程造成内存雪崩与闪退。
- ChronoTrident 动态捕获此处的关键分支指令，将 `cmp word ptr [esp+0x9c], 0x0c; je ...` 现场改造为 `nop; jmp`，彻底终结递归死循环。

### 4. 代码与数据“双重互锁”机制 (击穿 XTA JIT 缓存壁垒)
- Windows on ARM 通过 **XTA (x86-to-ARM64) JIT 执行引擎** (`xtajitse.dll`) 缓存翻译后的代码块，单纯修改代码段可能因命中陈旧缓存而失效。
- ChronoTrident 引入创新性的“代码与数据双重互锁”策略：不仅修补代码入口，更直接向未参与 JIT 编译的 `.data` 数据段写入就绪态运行变量：
  - `g_InitOnceIsStandaloneIEDisabled = 2` (一次性初始化已完成)
  - `g_fIsStandaloneIEDisabled = 0` (独立运行禁止标志置假)
  - `g_InitOnceIsSBEEnabled = 2` (SBE 初始化完成)
  - `g_fIsSBEEnabled = 0` (精简浏览器模式置假)
  - `g_IconsVisible = 1` 与 `g_ShowIconsCommand = 1` (桌面图标呈现)

### 5. 四阶收敛式 Edge BHO 与安装器门控深度中和
- 精确清理并拦截 Edge 重定向浏览器辅助对象 (`ie_to_edge_bho.dll`，CLSID `{1FD49718-1D00-4B19-AF5F-070AF6D5D54C}`)。
- **解锁 Edge 未公开的 4 键策略门控**（写入 64 位 `HKLM\SOFTWARE\Microsoft\Internet Explorer\Main\FeatureControl\FEATURE_BYPASS_SBE_D14030E5D684`）——若缺少该键，Edge `setup.exe` 更新时会无视 `PreventBHOInstall = 1` 强行重装 BHO，且 `ie_to_edge_bho.dll` 在 Win10 20H2~22H2 及 Win11 上会无视 `RedirectMode = 0`。
- 全局固化 Edge 企业策略阻断重定向：
  - `RedirectSitesFromInternetExplorerRedirectMode = 0` (永不重定向)
  - `RedirectSitesFromInternetExplorerPreventBHOInstall = 1` (跨 Edge 自动更新彻底阻断重装)
- 静默旁路首次运行配置向导与侵入式遥测弹窗 (`DisableFirstRunCustomize = 1`、`NoBrowserBars = 1`)。

### 6. 控制面板“主页输入框”完整显化复原
- 逆向解除 `inetcpl.cpl`（Internet 属性）中 `GeneralPageDialogProc` 的控件折叠逻辑，让现代 Windows 11 中被隐藏的主页配置区与按钮群重见天日。

---

## 🛠️ 安装与使用指南

ChronoTrident 采用纯 Go 编译为单一绿色无依赖、零 CGO 的原生可执行程序（约 2.3 MB），**单个文件同时集成原生 Win32 GUI 安装器、IFEO 拦截引擎与 CLI 工具**。

### 🖥️ 纯 Go 原生 GUI 图形化安装器（推荐）

前往 [GitHub Releases](https://github.com/AotianNeo/ChronoTrident/releases/latest) 下载对应架构的可执行文件：
- **`chronotrident_amd64.exe`** — Intel / AMD 64 位 Windows 桌面与服务器
- **`chronotrident_arm64.exe`** — Windows on ARM（骁龙 X / SQ / Apple Silicon 虚拟机）

**直接双击运行**即可打开纯 Go 编写的原生 Win32 安装与控制中心：
- **纯 Go 零外部框架**：直接调用 Win32 原生 API（`user32` / `gdi32` / `comctl32` / `dwmapi`），支持 Per-Monitor V2 高分屏矢量缩放，并自动适配 Windows 11 浅色 / 深色主题与圆角窗口。
- **中英文双语界面**：自动识别系统语言，右上角支持一键实时切换 `中文` / `EN`。
- **实时内核遥测看板**：动态展示系统版本、架构、权限态、IFEO 拦截状态、控制面板主页复原、Edge BHO 防护及 `PROTECTEDMODE64` 状态。
- **无感 UAC 自动提权**：普通用户双击即可立即查看状态和执行特征码自检；点击「一键安装」或「卸载还原」时自动拉起 UAC 提权并续跑安装流程。
- **并发特征码自检**：多线程并发扫描本机 `ieframe.dll`、`inetcpl.cpl` 与 WoA `iexplore.exe`，实时校验所有运行时补丁锚点 RVA。
- **Win10 / Win11 自适应双模式引擎**：
  - **Windows 10（x64 / x86）**：动态扫描本机 `iertutil.dll` 与 `ieframe.dll`，校验微软原生旁路键 `FEATURE_BYPASS_SBE_FDD5E421`（GUID `{FDD5E421-3BB0-4119-B0EF-F7DE2C1C93E7}`）。命中后**默认采用「纯注册表零挂钩」方案**——不部署 EXE、不写 IFEO、零进程开销，同时中和 Edge BHO、恢复控制面板主页与 64 位增强保护选项；GUI 中亦保留可选「强制启用 IFEO」开关。
  - **Windows 11 / Windows on ARM / 未来删去 FCK 的 Win10 ESU 更新**：自动无缝切换至 **IFEO 零磁盘篡改动态拦截引擎**。
- **高级选项原地复原**：默认恢复 Internet 选项中被微软隐藏的「针对增强保护模式启用 64 位进程」复选框（`inetcpl.cpl,-4755`），并提供一键启动 IE 与打开 Internet 选项入口。

| 简体中文界面 | English UI |
| :---: | :---: |
| <img src="docs/screenshots/gui_zh.png" width="420" alt="ChronoTrident GUI 简体中文界面"> | <img src="docs/screenshots/gui_en.png" width="420" alt="ChronoTrident GUI English"> |

### 🚀 命令行一键极速部署（需管理员权限）

以管理员身份打开 CMD 或 PowerShell，运行：

```cmd
:: 智能自动部署（Win10 x64 默认走纯注册表零挂钩；Win11 / WoA 自动启用 IFEO 引擎）
chronotrident.exe --install

:: 若需在任意系统上显式强制启用 IFEO 拦截引擎
chronotrident.exe --install-ifeo --with-cpl

:: 若需显式仅执行 Win10 纯注册表零挂钩方案（无 IFEO、不复制 EXE）
chronotrident.exe --install-registry
```

执行后程序会自动完成：
1. **Win10 x64/x86（二进制校验支持 FCK）**：直接写入 64 位与 32 位 `FEATURE_BYPASS_SBE_FDD5E421`，无需挂载 IFEO 调试器，零后台进程开销。
2. **Win11 / Windows on ARM（或 `--install-ifeo`）**：复制自身至 `C:\ProgramData\ChronoTrident\chronotrident.exe`（支持 IE 运行期间原子重命名热升级），并注册 `iexplore.exe`、`rundll32.exe` 和 `control.exe` 的 IFEO 映像劫持调试器。
3. 注入 Edge 反重定向组策略并深度清除残留 BHO 劫持键值。
4. 恢复 Internet 选项高级面板中的 `PROTECTEDMODE64` 64 位增强保护复选框。
5. 在公共桌面自动生成可正常使用的 Internet Explorer 快捷方式。

### 🧹 零残留平滑卸载

若需将系统环境完全恢复至出厂初始状态，只需执行（同步清除 IFEO 调试器及 Win10 FCK 键值）：

```cmd
chronotrident.exe --uninstall
```

系统内所有的 IFEO 劫持注册表项、策略控制键均会被无损抹除，绝不损坏任何系统文件。

---

## 🔍 高级诊断与逆向工程模式

### 启发式动态内存扫描 (`--scan`)

在不改动任何字节的前提下，针对当前系统的任意 PE 二进制文件进行目标点启发式扫描与地址解析：

```cmd
chronotrident.exe --scan C:\Windows\System32\ieframe.dll C:\Windows\System32\inetcpl.cpl
```

典型输出：
```text
[*] Scanning: C:\Windows\System32\ieframe.dll
  [+] StandaloneIE_InitOnceDirect        | VA: 0x1802E8A10 | RVA: 0x02E8A10 | Orig: 488D0D123456 | Patch: C705...
  [+] SBE_InitOnceDirect                 | VA: 0x1802E9B30 | RVA: 0x02E9B30 | Orig: 488D0D654321 | Patch: C705...
  [+] OpenInEdge_ConditionalBranch       | VA: 0x1801C2050 | RVA: 0x01C2050 | Orig: 0F85A0000000 | Patch: 90E9A0000000
```

### 独立离线文件打补丁模式 (`--patch-file`)

专为离线固件封装、嵌入式工控镜像定制研发，可对提取出的目标二进制执行落盘修改，并通过 `imagehlp` 规范重算修正 `PE CheckSum` 校验和：

```cmd
chronotrident.exe --patch-file C:\Test\ieframe.dll C:\Test\ieframe_patched.dll
```

---

## 🔬 第一性原理逆向解密

<details>
<summary><b>1. 为什么 <code>iexplore.exe -Embedding</code> 能在现代系统上原生运行？</b></summary>

当我们在现代 Windows 上直接双击 `iexplore.exe` 时，其入口点 `wWinMain` 会走主交互路径，调用 `SHOpenFolderWindow` 并评估当前会话是否需要执行 `ShouldOpenInEdge`。一旦检测到 Edge 劫持策略激活，它便会构造 `ShellExecuteExW` 将当前 URL 转交 `msedge.exe`，自身随即调用 `ExitProcess(0)` 退出。

但若追加了 `-Embedding` 命令行参数（或者通过 COM 接口 CLSID `{0002DF01-0000-0000-C000-000000000046}` 实例化）：
1. `wWinMain` 解析参数后确认自身属于 **ActiveX / OLE 进程内就地自动化服务 (In-Place Automation Server)**。
2. 此状态下系统强制旁路普通浏览器窗口的外壳导航生命周期，直接跳过 `ShouldOpenInEdge`。
3. 控制权直抵 `CIEFrameServer::Register()` 并步入标准消息循环。
ChronoTrident 通过动态状态伪装，让所有常规交互启动也能获得甚至超越 `-Embedding` 的稳定纯净度。
</details>

<details>
<summary><b>2. 揭秘 Windows on ARM (WoA) 的 WOW64 架构判定异常</b></summary>

在 Windows on ARM 系统中，32 位的 `iexplore.exe` 内嵌了如下架构探测汇编片段：
```asm
call    ds:__imp__GetNativeSystemInfo
cmp     word ptr [esp+9Ch], 0Ch    ; 0x0C 代表 PROCESSOR_ARCHITECTURE_ARM64
je      short loc_Continue32Bit
call    ThunkTo64BitFrame          ; 委托给 64 位 iexplore.exe
```
但在 Win11 WoA 的 x86 WOW64 模拟子系统中，微软统一的 64 位翻译框架导致 `GetNativeSystemInfo` 写入了 `0x0009` (`PROCESSOR_ARCHITECTURE_AMD64`)。对比失败后程序跳转进 `ThunkTo64BitFrame`；而 64 位实例在重新校验后又认为自身应由 32 位处理，从而陷入了无休止的相互拉起循环。

ChronoTrident 将跳转条件字 `0F 84` (`je`) 动态篡改为 `90 E9` (`nop; jmp`)，从根本上锁死执行流，确保进程顺利呈现。
</details>

<details>
<summary><b>3. 为什么 ChronoTrident 的特征码在跨越多个版本后仍然坚如磐石？</b></summary>

与容易因微小偏移失效的传统硬编码基址不同，ChronoTrident 依赖的是 **领域不变量 (Domain Invariants)**：
1. **语义级操作码匹配**：仅锚定指令骨架（如 `48 8D 0D` 即 `lea rcx, [rip+offset]`）及操作数语义，完全脱离绝对虚拟地址。
2. **锚点溯源反向遍历**：先定位高熵不变常量（如特征 GUID、关键字符串标签），再向上回溯函数序言（Prologue），以确定关键调度表地址。
3. **PE 节区逻辑自校验**：扫描器解构 PE Header 中的节区表（Section Table），对所有计算出的相对虚拟偏移进行 `.text` 与 `.data` 边界合法性数学校验，杜绝非法解引用。
</details>

<details>
<summary><b>4. 揭秘 Win10 纯注册表终极闭环：为什么单独配置 <code>PreventBHOInstall=1</code> 依然会被 Edge 更新重装？</b></summary>

逆向分析 Win10 系统原生二进制（`ieframe.dll` / `inetcpl.cpl` / `iertutil.dll`）与 Microsoft Edge 二进制（`ie_to_edge_bho.dll` / `Installer\setup.exe`）后，发现微软实际埋设了**两套完全独立的 `FEATURE_BYPASS_SBE_*` 门控键**：

1. **Win10 系统原生旁路键（`FEATURE_BYPASS_SBE_FDD5E421`）**：
   - 仅由 Win10 的 `ieframe.dll`（`InitOnceIsSBEEnabled`、`InitOnceIsStandaloneIEDisabled`）与 `inetcpl.cpl`（`HideIEOnlySettings`）校验，在 Win11（`22621+` / `26100+` / `28000+`）中已被微软源码级删除。
2. **Edge 安装器与 BHO 策略解锁键（`FEATURE_BYPASS_SBE_D14030E5D684` / `C024E5C43112` / `08A97D41B2F8` / `73CACB760290`）**：
   - Edge 安装器 `setup.exe`（遥测事件 `Microsoft.Setup.Install.IEFCKExceptionSet`）与 `ie_to_edge_bho.dll` 均检查 64 位 `HKLM\SOFTWARE\Microsoft\Internet Explorer\Main\FeatureControl\` 下是否存在这 4 个空键之一。
   - 在 Win10 20H2~22H2 桌面版及全部 Win11 上，**若缺少这 4 个键之一**：`setup.exe` 会短路跳过 `PreventBHOInstall = 1` 并在每次 Edge 更新时修复重装 BHO；`ie_to_edge_bho.dll` 也会无视 `RedirectMode = 0`。
   - 只要配齐 `FEATURE_BYPASS_SBE_D14030E5D684` + `RedirectMode = 0` + `PreventBHOInstall = 1`，不仅 Edge 更新永不偷装 BHO，即便保留 BHO 启用也会 100% 静默哑火且无 Edge 推销弹窗。
</details>

---

## 🏗️ 跨平台支持矩阵

| 芯片与操作系统架构 | 目标二进制 | 核心补丁实现策略 | 实机验证状态 |
| :--- | :--- | :--- | :---: |
| **x86_64 / AMD64** | `ieframe.dll`, `inetcpl.cpl` | IFEO 拦截 + RIP 相对偏移指令实时重写 | ✅ **通过实测 (Win11 24H2)** |
| **ARM64 / ARM64EC** | `ieframe.dll` (ARM64X) | PC-Relative ADRP/LDR 常量池指针动态篡改 | ✅ **通过实测 (Win11 24H2 WoA)** |
| **CHPE32 / x86** | `iexplore.exe` | Thunk 旁路 (`90 E9`) + `.data` 状态段强行互锁 | ✅ **通过实测 (Win11 24H2 WoA)** |

---

## 💻 源码编译构建与 GitHub Actions 自动发布

ChronoTrident 拥有纯净的工程设计，零 CGO 依赖，内置纯 Go 编写的 PE 资源生成器 `tools/genrsrc`（自动内嵌多分辨率图标、ComCtl v6 / Per-Monitor V2 高分屏清单与版本元数据），支持在 macOS、Linux 或 Windows 本机一键交叉编译：

```bash
# 克隆仓库
git clone https://github.com/AotianNeo/ChronoTrident.git
cd ChronoTrident

# 生成 Windows .syso 资源对象（图标 + 清单 + 版本信息）
go generate ./...

# 为 Windows x64 (AMD64) 编译
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w -H=windowsgui" -o bin/chronotrident_amd64.exe .

# 为 Windows on ARM (ARM64) 编译
CGO_ENABLED=0 GOOS=windows GOARCH=arm64 go build -trimpath -ldflags="-s -w -H=windowsgui" -o bin/chronotrident_arm64.exe .
```

### GitHub Actions 持续集成与自动发布流水线
- **持续集成 (`.github/workflows/ci.yml`)**：每次向 `main` 分支推送或提交 PR 时，自动运行单元测试、跨架构 `go vet`、纯 Go PE 资源生成、双架构编译以及 PE `.rsrc` 节区校验。
- **自动发布 (`.github/workflows/release.yml`)**：推送语义化版本标签（如 `git tag v1.1.0 && git push origin v1.1.0`）或在 Actions 页面手动触发 `workflow_dispatch`，自动构建并发布 `chronotrident_amd64.exe`、`chronotrident_arm64.exe`、双架构便携 ZIP 包与 `SHA256SUMS.txt` 校验文件至 GitHub Releases。

---

## ⚖️ 开源协议与合规声明

本项目依据 [MIT License](LICENSE) 规范开放源代码。

**合规性声明**：ChronoTrident 研发之核心目的旨在为关键工业自动化系统 (SCADA)、传统企业内部 ERP/OA 门户兼容、金融级 USB-Key 证书交互及计算机软硬件发展史提供非侵入式的兼容性运行环境。文中提及之 Microsoft、Windows 及 Internet Explorer 等均为微软公司旗下注册商标，本项目与微软公司不存在任何官方商业关联。
