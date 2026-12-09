//go:build windows

package main

import (
	"fmt"
	"math"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	moduser32   = windows.NewLazySystemDLL("user32.dll")
	modgdi32    = windows.NewLazySystemDLL("gdi32.dll")
	modcomctl32 = windows.NewLazySystemDLL("comctl32.dll")
	moddwmapi   = windows.NewLazySystemDLL("dwmapi.dll")
	moduxtheme  = windows.NewLazySystemDLL("uxtheme.dll")

	procRegisterClassExW             = moduser32.NewProc("RegisterClassExW")
	procCreateWindowExW              = moduser32.NewProc("CreateWindowExW")
	procDefWindowProcW               = moduser32.NewProc("DefWindowProcW")
	procDestroyWindow                = moduser32.NewProc("DestroyWindow")
	procShowWindow                   = moduser32.NewProc("ShowWindow")
	procUpdateWindow                 = moduser32.NewProc("UpdateWindow")
	procGetMessageW                  = moduser32.NewProc("GetMessageW")
	procTranslateMessage             = moduser32.NewProc("TranslateMessage")
	procDispatchMessageW             = moduser32.NewProc("DispatchMessageW")
	procPostQuitMessage              = moduser32.NewProc("PostQuitMessage")
	procPostMessageW                 = moduser32.NewProc("PostMessageW")
	procSendMessageW                 = moduser32.NewProc("SendMessageW")
	procSetWindowTextW               = moduser32.NewProc("SetWindowTextW")
	procEnableWindow                 = moduser32.NewProc("EnableWindow")
	procInvalidateRect               = moduser32.NewProc("InvalidateRect")
	procBeginPaint                   = moduser32.NewProc("BeginPaint")
	procEndPaint                     = moduser32.NewProc("EndPaint")
	procGetClientRect                = moduser32.NewProc("GetClientRect")
	procAdjustWindowRectExForDpi     = moduser32.NewProc("AdjustWindowRectExForDpi")
	procAdjustWindowRectEx           = moduser32.NewProc("AdjustWindowRectEx")
	procGetSystemMetrics             = moduser32.NewProc("GetSystemMetrics")
	procLoadCursorW                  = moduser32.NewProc("LoadCursorW")
	procLoadImageW                   = moduser32.NewProc("LoadImageW")
	procFillRect                     = moduser32.NewProc("FillRect")
	procDrawTextW                    = moduser32.NewProc("DrawTextW")
	procGetDpiForWindow              = moduser32.NewProc("GetDpiForWindow")
	procGetDpiForSystem              = moduser32.NewProc("GetDpiForSystem")
	procSetProcessDpiAwarenessCtx    = moduser32.NewProc("SetProcessDpiAwarenessContext")
	procSetWindowSubclass            = modcomctl32.NewProc("SetWindowSubclass")
	procDefSubclassProc              = modcomctl32.NewProc("DefSubclassProc")
	procInitCommonControlsEx         = modcomctl32.NewProc("InitCommonControlsEx")
	procTrackMouseEvent              = moduser32.NewProc("TrackMouseEvent")
	procGetUserDefaultUILanguage     = modkernel32.NewProc("GetUserDefaultUILanguage")
	procGetModuleHandleW             = modkernel32.NewProc("GetModuleHandleW")
	procDwmSetWindowAttribute        = moddwmapi.NewProc("DwmSetWindowAttribute")
	procSetWindowTheme               = moduxtheme.NewProc("SetWindowTheme")

	procCreateFontIndirectW     = modgdi32.NewProc("CreateFontIndirectW")
	procCreateSolidBrush        = modgdi32.NewProc("CreateSolidBrush")
	procCreatePen               = modgdi32.NewProc("CreatePen")
	procSelectObject            = modgdi32.NewProc("SelectObject")
	procDeleteObject            = modgdi32.NewProc("DeleteObject")
	procSetBkMode               = modgdi32.NewProc("SetBkMode")
	procSetBkColor              = modgdi32.NewProc("SetBkColor")
	procSetTextColor            = modgdi32.NewProc("SetTextColor")
	procRoundRect               = modgdi32.NewProc("RoundRect")
	procEllipse                 = modgdi32.NewProc("Ellipse")
	procMoveToEx                = modgdi32.NewProc("MoveToEx")
	procLineTo                  = modgdi32.NewProc("LineTo")
	procPolygon                 = modgdi32.NewProc("Polygon")
	procCreateCompatibleDC      = modgdi32.NewProc("CreateCompatibleDC")
	procCreateCompatibleBitmap  = modgdi32.NewProc("CreateCompatibleBitmap")
	procBitBlt                  = modgdi32.NewProc("BitBlt")
	procDeleteDC                = modgdi32.NewProc("DeleteDC")
	procGetStockObject          = modgdi32.NewProc("GetStockObject")
)

const (
	wmCreate         = 0x0001
	wmDestroy        = 0x0002
	wmPaint          = 0x000F
	wmClose          = 0x0010
	wmEraseBkgnd     = 0x0014
	wmSetFont        = 0x0030
	wmDrawItem       = 0x002B
	wmSetIcon        = 0x0080
	wmCommand        = 0x0111
	wmCtlColorEdit   = 0x0133
	wmCtlColorStatic = 0x0138
	wmMouseMove      = 0x0200
	wmMouseLeave     = 0x02A3
	wmAppLog         = 0x8001
	wmAppDone        = 0x8002
	wmAppAutoRun     = 0x8003

	wsOverlapped   = 0x00000000
	wsCaption      = 0x00C00000
	wsSysMenu      = 0x00080000
	wsMinimizeBox  = 0x00020000
	wsVisible      = 0x10000000
	wsChild        = 0x40000000
	wsTabStop      = 0x00010000
	wsVScroll      = 0x00200000
	wsClipChildren = 0x02000000

	bsOwnerDraw  = 0x0000000B
	esMultiline  = 0x0004
	esAutoVScroll = 0x0040
	esReadOnly   = 0x0800
	emSetSel     = 0x00B1
	emReplaceSel = 0x00C2
	emScrollCaret = 0x00B7

	dtLeft        = 0x00000000
	dtCenter      = 0x00000001
	dtRight       = 0x00000002
	dtVCenter     = 0x00000004
	dtSingleLine  = 0x00000020
	dtNoPrefix    = 0x00000800
	dtEndEllipsis = 0x00008000

	odsSelected = 0x0001
	odsDisabled = 0x0004
	odsFocus    = 0x0010

	tmeLeave = 0x00000002

	psSolid    = 0
	nullPen    = 8
	transparent = 1
	srcCopy    = 0x00CC0020

	smCxScreen = 0
	smCyScreen = 1

	idcArrow  = 32512
	imageIcon = 1
	lrDefaultColor = 0x0000

	dwmwaUseImmersiveDarkMode = 20
	dwmwaWindowCornerPref     = 33
	dwmwcpRound               = 2

	// Control IDs
	idBtnLang      = 1001
	idBtnRefresh   = 1002
	idChkCPL       = 1010
	idChkAdv64     = 1011
	idChkShortcut  = 1012
	idChkIso64     = 1013
	idBtnInstall   = 1020
	idBtnUninstall = 1021
	idBtnScan      = 1022
	idBtnLaunchIE  = 1023
	idBtnIEOpts    = 1024
	idEditLog      = 1030
	idBtnGitHub    = 1040
)

type point struct {
	X, Y int32
}

type rect struct {
	Left, Top, Right, Bottom int32
}

type wndClassExW struct {
	CbSize        uint32
	Style         uint32
	LpfnWndProc   uintptr
	CbClsExtra    int32
	CbWndExtra    int32
	HInstance     uintptr
	HIcon         uintptr
	HCursor       uintptr
	HbrBackground uintptr
	LpszMenuName  *uint16
	LpszClassName *uint16
	HIconSm       uintptr
}

type msgStruct struct {
	Hwnd    uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      point
}

type paintStruct struct {
	Hdc         uintptr
	FErase      int32
	RcPaint     rect
	FRestore    int32
	FIncUpdate  int32
	RgbReserved [32]byte
}

type drawItemStruct struct {
	CtlType    uint32
	CtlID      uint32
	ItemID     uint32
	ItemAction uint32
	ItemState  uint32
	HwndItem   uintptr
	HDC        uintptr
	RcItem     rect
	ItemData   uintptr
}

type initCommonControlsEx struct {
	DwSize uint32
	DwICC  uint32
}

type trackMouseEventStruct struct {
	CbSize      uint32
	DwFlags     uint32
	HwndTrack   uintptr
	DwHoverTime uint32
}

type logFontW struct {
	LfHeight         int32
	LfWidth          int32
	LfEscapement     int32
	LfOrientation    int32
	LfWeight         int32
	LfItalic         byte
	LfUnderline      byte
	LfStrikeOut      byte
	LfCharSet        byte
	LfOutPrecision   byte
	LfClipPrecision  byte
	LfQuality        byte
	LfPitchAndFamily byte
	LfFaceName       [32]uint16
}

func rgb(r, g, b uint8) uint32 {
	return uint32(r) | (uint32(g) << 8) | (uint32(b) << 16)
}

type uiPalette struct {
	dark           bool
	bg             uint32
	cardBg         uint32
	cardBorder     uint32
	divider        uint32
	textPrimary    uint32
	textMuted      uint32
	accent         uint32
	accentHover    uint32
	accentPressed  uint32
	dangerText     uint32
	dangerBorder   uint32
	dangerHoverBg  uint32
	secBtnBg       uint32
	secBtnHover    uint32
	secBtnPressed  uint32
	secBtnBorder   uint32
	disabledBg     uint32
	disabledText   uint32
	greenDot       uint32
	greenBg        uint32
	greenText      uint32
	amberDot       uint32
	amberBg        uint32
	amberText      uint32
	grayDot        uint32
	logBg          uint32
	logText        uint32
	chkBorder      uint32
	chkHoverBg     uint32
}

func getPalette(dark bool) uiPalette {
	if dark {
		return uiPalette{
			dark:          true,
			bg:            rgb(20, 24, 33),
			cardBg:        rgb(29, 36, 49),
			cardBorder:    rgb(48, 59, 80),
			divider:       rgb(44, 54, 72),
			textPrimary:   rgb(241, 245, 249),
			textMuted:     rgb(148, 163, 184),
			accent:        rgb(14, 132, 232),
			accentHover:   rgb(36, 152, 248),
			accentPressed: rgb(8, 102, 186),
			dangerText:    rgb(248, 113, 113),
			dangerBorder:  rgb(153, 56, 62),
			dangerHoverBg: rgb(64, 28, 34),
			secBtnBg:      rgb(38, 47, 64),
			secBtnHover:   rgb(51, 63, 86),
			secBtnPressed: rgb(30, 38, 52),
			secBtnBorder:  rgb(66, 80, 106),
			disabledBg:    rgb(35, 41, 54),
			disabledText:  rgb(100, 116, 139),
			greenDot:      rgb(34, 197, 94),
			greenBg:       rgb(20, 62, 42),
			greenText:     rgb(134, 239, 172),
			amberDot:      rgb(251, 191, 36),
			amberBg:       rgb(66, 48, 18),
			amberText:     rgb(253, 224, 71),
			grayDot:       rgb(100, 116, 139),
			logBg:         rgb(13, 17, 24),
			logText:       rgb(212, 228, 246),
			chkBorder:     rgb(96, 114, 144),
			chkHoverBg:    rgb(38, 48, 66),
		}
	}
	return uiPalette{
		dark:          false,
		bg:            rgb(243, 246, 250),
		cardBg:        rgb(255, 255, 255),
		cardBorder:    rgb(219, 227, 238),
		divider:       rgb(232, 238, 245),
		textPrimary:   rgb(15, 23, 42),
		textMuted:     rgb(92, 106, 126),
		accent:        rgb(0, 120, 212),
		accentHover:   rgb(16, 134, 224),
		accentPressed: rgb(0, 94, 166),
		dangerText:    rgb(198, 40, 40),
		dangerBorder:  rgb(235, 182, 182),
		dangerHoverBg: rgb(254, 242, 242),
		secBtnBg:      rgb(255, 255, 255),
		secBtnHover:   rgb(241, 246, 252),
		secBtnPressed: rgb(228, 237, 248),
		secBtnBorder:  rgb(203, 213, 225),
		disabledBg:    rgb(238, 242, 247),
		disabledText:  rgb(148, 163, 184),
		greenDot:      rgb(22, 163, 74),
		greenBg:       rgb(220, 252, 231),
		greenText:     rgb(21, 128, 61),
		amberDot:      rgb(217, 119, 6),
		amberBg:       rgb(254, 243, 199),
		amberText:     rgb(180, 83, 9),
		grayDot:       rgb(148, 163, 184),
		logBg:         rgb(248, 250, 252),
		logText:       rgb(30, 41, 59),
		chkBorder:     rgb(148, 163, 184),
		chkHoverBg:    rgb(241, 245, 249),
	}
}

type uiStrings struct {
	winTitle      string
	subtitle      string
	langBtn       string
	secStatus     string
	btnRefresh    string
	badgeAdmin    string
	badgeStdUser  string
	lblOS         string
	lblArch       string
	itemIEHook       string
	itemNativeFCK    string
	itemCPLHook      string
	itemEdgeGuard    string
	itemAdv64        string
	stActive         string
	stActiveNoHook   string
	stNotInst        string
	stEnabled        string
	stRestoredNative string
	stDisabled       string
	stNeutralized    string
	stBHOPresent     string
	stNotConfig      string
	stRestored       string
	stHidden         string
	secOptions       string
	chkCPL           string
	chkForceIFEO     string
	chkAdv64         string
	chkShortcut      string
	chkIso64         string
	btnInstall       string
	btnUpgrade       string
	btnUninstall     string
	btnScan          string
	btnLaunchIE      string
	btnIEOpts        string
	footerHint       string
	logReady         string
	logReadyWin10    string
	logElevating     string
	logElevCancel    string
	logInstStart     string
	logInstStartFCK  string
	logInstDone      string
	logInstFail      string
	logUninStart     string
	logUninDone      string
	logUninFail      string
	logScanStart     string
	logScanDone      string
	logLaunchIE      string
	logLaunchOpts    string
}

func getStrings(zh bool) uiStrings {
	if zh {
		return uiStrings{
			winTitle:      "ChronoTrident 时序三叉戟 — 安装与控制中心",
			subtitle:      "零磁盘篡改 · Windows 10/11 原生 IE & Trident 运行时唤醒引擎",
			langBtn:       "EN",
			secStatus:     "环境与内核拦截状态",
			btnRefresh:    "刷新",
			badgeAdmin:    "管理员权限",
			badgeStdUser:  "标准用户 (执行时自动提权)",
			lblOS:         "系统版本",
			lblArch:       "运行架构",
			itemIEHook:       "IE 内核 IFEO 拦截",
			itemNativeFCK:    "Win10 原生注册表旁路",
			itemCPLHook:      "控制面板主页复原",
			itemEdgeGuard:    "Edge BHO 与策略防护",
			itemAdv64:        "64 位增强保护选项",
			stActive:         "已激活",
			stActiveNoHook:   "已激活 (免挂钩)",
			stNotInst:        "未安装",
			stEnabled:        "已启用",
			stRestoredNative: "原生已恢复",
			stDisabled:       "未启用",
			stNeutralized:    "已中和 (无重定向)",
			stBHOPresent:     "检测到 Edge BHO",
			stNotConfig:      "未配置",
			stRestored:       "已恢复显示",
			stHidden:         "系统默认隐藏",
			secOptions:       "部署配置选项",
			chkCPL:           "拦截控制面板 (rundll32 / control) — 恢复 Internet 选项「主页」设置",
			chkForceIFEO:     "强制启用 IFEO 调试拦截（Win10 默认走纯注册表零挂钩方案，无需勾选）",
			chkAdv64:         "恢复高级选项「针对增强保护模式启用 64 位进程」复选框 (PROTECTEDMODE64)",
			chkShortcut:      "在公共桌面创建 Internet Explorer 快捷方式",
			chkIso64:         "启用 64 位标签页进程 (Isolation64Bit=1，不勾选可兼容 32 位 ActiveX)",
			btnInstall:       "一键安装",
			btnUpgrade:       "重新部署",
			btnUninstall:     "卸载还原",
			btnScan:          "特征码自检",
			btnLaunchIE:      "启动 IE",
			btnIEOpts:        "Internet 选项",
			footerHint:       "零磁盘篡改 · SFC / WRP 免疫 · 跨 Windows 累积更新持久生效",
			logReady:         "就绪。可点击「特征码自检」实时校验本机系统二进制，或直接「一键安装」。",
			logReadyWin10:    "检测到 Win10 原生 FCK 旁路支持（FEATURE_BYPASS_SBE_FDD5E421），默认采用「纯注册表零挂钩」方案。",
			logElevating:     "当前为标准用户权限，正在通过 UAC 请求管理员提权并继续操作...",
			logElevCancel:    "已取消 UAC 提权请求。",
			logInstStart:     "开始部署 ChronoTrident IFEO 内核拦截引擎...",
			logInstStartFCK:  "开始应用 Win10 纯注册表零挂钩复活方案（无 IFEO、无进程拦截）...",
			logInstDone:      "部署完成！现在可直接点击「启动 IE」或「Internet 选项」验证效果。",
			logInstFail:      "部署失败：%v",
			logUninStart:     "开始无损卸载 ChronoTrident 配置项...",
			logUninDone:      "卸载完成，已无损移除所有 IFEO 调试器及 FCK 旁路键值。",
			logUninFail:      "卸载失败：%v",
			logScanStart:     "正在并发扫描系统 ieframe.dll / inetcpl.cpl / iexplore.exe 特征码...",
			logScanDone:      "扫描完成：共检测 %d 个系统 PE 文件，精准命中 %d 个运行时补丁锚点。",
			logLaunchIE:      "正在拉起 Internet Explorer...",
			logLaunchOpts:    "正在打开 Internet 属性 (inetcpl.cpl)...",
		}
	}
	return uiStrings{
		winTitle:         "ChronoTrident — Installer & Control Center",
		subtitle:         "Zero-Tamper Internet Explorer & Trident Runtime Resurrector",
		langBtn:          "中文",
		secStatus:        "Environment & Kernel Hook Status",
		btnRefresh:       "Refresh",
		badgeAdmin:       "Administrator",
		badgeStdUser:     "Standard User (Auto-UAC)",
		lblOS:            "OS Build",
		lblArch:          "Architecture",
		itemIEHook:       "IE Kernel IFEO Hook",
		itemNativeFCK:    "Win10 Native FCK Bypass",
		itemCPLHook:      "Control Panel Homepage UI",
		itemEdgeGuard:    "Edge BHO & Redirect Guard",
		itemAdv64:        "64-bit EPM Option",
		stActive:         "Active",
		stActiveNoHook:   "Active (No Hook)",
		stNotInst:        "Not Installed",
		stEnabled:        "Enabled",
		stRestoredNative: "Restored (FCK)",
		stDisabled:       "Disabled",
		stNeutralized:    "Neutralized",
		stBHOPresent:     "Edge BHO Present",
		stNotConfig:      "Not Configured",
		stRestored:       "Restored in UI",
		stHidden:         "Hidden by OS",
		secOptions:       "Deployment Options",
		chkCPL:           "Hook Control Panel (rundll32 / control) — Restore Homepage UI in inetcpl.cpl",
		chkForceIFEO:     "Force IFEO Runtime Debugger Hook (Win10 defaults to zero-hook Registry-Only)",
		chkAdv64:         "Restore \"Enable 64-bit processes for Enhanced Protected Mode\" option",
		chkShortcut:      "Create Internet Explorer shortcut on Public Desktop",
		chkIso64:         "Enable 64-bit Tab Processes (Isolation64Bit=1; keep unchecked for 32-bit ActiveX)",
		btnInstall:       "Install",
		btnUpgrade:       "Reinstall",
		btnUninstall:     "Uninstall",
		btnScan:          "Scan System",
		btnLaunchIE:      "Launch IE",
		btnIEOpts:        "IE Options",
		footerHint:       "Zero-Disk-Tamper · SFC / WRP Immune · Survives Windows Cumulative Updates",
		logReady:         "Ready. Click 'Scan System' to verify PE signatures or click 'Install' to deploy.",
		logReadyWin10:    "Win10 native FCK bypass (FEATURE_BYPASS_SBE_FDD5E421) verified. Defaulting to zero-hook Registry-Only mode.",
		logElevating:     "Standard user detected. Requesting Administrator privileges via UAC...",
		logElevCancel:    "UAC elevation was canceled.",
		logInstStart:     "Deploying ChronoTrident IFEO runtime interceptor...",
		logInstStartFCK:  "Applying Win10 Registry-Only zero-hook bypass (no IFEO, no process overhead)...",
		logInstDone:      "Deployment succeeded! Click 'Launch IE' or 'IE Options' to verify.",
		logInstFail:      "Deployment failed: %v",
		logUninStart:     "Removing ChronoTrident IFEO hooks and FCK registry keys...",
		logUninDone:      "Uninstalled cleanly. All ChronoTrident hooks and FCK keys have been removed.",
		logUninFail:      "Uninstall failed: %v",
		logScanStart:     "Concurrently scanning ieframe.dll / inetcpl.cpl / iexplore.exe signatures...",
		logScanDone:      "Scan finished: %d system PE binaries inspected, %d patch anchors verified.",
		logLaunchIE:      "Launching Internet Explorer...",
		logLaunchOpts:    "Opening Internet Properties (inetcpl.cpl)...",
	}
}

type guiApp struct {
	hwnd      uintptr
	hInstance uintptr
	dpi       int32
	isZh      bool
	pal       uiPalette
	str       uiStrings
	status    SystemStatus
	busy      bool
	startOpts GUIOptions

	// Checkbox state
	optCPL       bool
	optForceIFEO bool
	optAdv64     bool
	optShortcut  bool
	optIso64     bool

	// Hover tracking map[ctlID]bool
	hovered map[int32]bool

	// Child handles
	hBtnLang      uintptr
	hBtnRefresh   uintptr
	hChkCPL       uintptr
	hChkAdv64     uintptr
	hChkShortcut  uintptr
	hChkIso64     uintptr
	hBtnInstall   uintptr
	hBtnUninstall uintptr
	hBtnScan      uintptr
	hBtnLaunchIE  uintptr
	hBtnIEOpts    uintptr
	hEditLog      uintptr
	hBtnGitHub    uintptr

	// GDI resources
	fontHeroTitle uintptr
	fontHeroSub   uintptr
	fontSection   uintptr
	fontBody      uintptr
	fontBodyBold  uintptr
	fontSmall     uintptr
	fontMono      uintptr
	brushBg       uintptr
	brushLogBg    uintptr
	hIconBig      uintptr
	hIconSmall    uintptr

	// Thread-safe log queue
	logMu    sync.Mutex
	logQueue []string
	logText  strings.Builder
}

var activeGUI *guiApp

func (a *guiApp) s(px int32) int32 {
	return int32(math.Round(float64(px) * float64(a.dpi) / 96.0))
}

func isSystemDarkTheme() bool {
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Themes\Personalize`, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue("AppsUseLightTheme")
	if err != nil {
		return false
	}
	return v == 0
}

func isChineseLocale() bool {
	langID, _, _ := procGetUserDefaultUILanguage.Call()
	primary := langID & 0x03FF
	return primary == 0x04 // LANG_CHINESE
}

func utf16Ptr(s string) *uint16 {
	p, _ := syscall.UTF16PtrFromString(s)
	return p
}

func createFont(face string, ptHeight int32, weight int32, dpi int32) uintptr {
	var lf logFontW
	lf.LfHeight = -int32(math.Round(float64(ptHeight) * float64(dpi) / 72.0))
	lf.LfWeight = weight
	lf.LfCharSet = 1 // DEFAULT_CHARSET
	lf.LfQuality = 5 // CLEARTYPE_QUALITY
	u := syscall.StringToUTF16(face)
	copy(lf.LfFaceName[:], u)
	h, _, _ := procCreateFontIndirectW.Call(uintptr(unsafe.Pointer(&lf)))
	return h
}

// RunGUIInstaller starts the native pure-Go Win32 GUI installer.
func RunGUIInstaller(opts GUIOptions) int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	// Ensure Per-Monitor V2 DPI awareness even if launched without embedded manifest
	procSetProcessDpiAwarenessCtx.Call(^uintptr(3)) // -4 = DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2

	icc := initCommonControlsEx{
		DwSize: uint32(unsafe.Sizeof(initCommonControlsEx{})),
		DwICC:  0x000040FF,
	}
	procInitCommonControlsEx.Call(uintptr(unsafe.Pointer(&icc)))

	hInst, _, _ := procGetModuleHandleW.Call(0)
	dpi := int32(96)
	if procGetDpiForSystem.Find() == nil {
		if d, _, _ := procGetDpiForSystem.Call(); d >= 96 {
			dpi = int32(d)
		}
	}

	zh := isChineseLocale()
	dark := isSystemDarkTheme()
	st := QuerySystemStatus()

	app := &guiApp{
		hInstance:    hInst,
		dpi:          dpi,
		isZh:         zh,
		pal:          getPalette(dark),
		str:          getStrings(zh),
		status:       st,
		startOpts:    opts,
		optCPL:       opts.InstallOpts.HookControlPanel,
		optForceIFEO: opts.InstallOpts.Mode == ModeIFEO || (!st.NativeFCKSupported && st.RecommendedMode == ModeIFEO),
		optAdv64:     opts.InstallOpts.RestoreAdv64Option,
		optShortcut:  opts.InstallOpts.CreateDesktopIcon,
		optIso64:     opts.InstallOpts.EnableIsolation64 || st.Isolation64Enabled,
		hovered:      make(map[int32]bool),
	}
	if opts.AutoAction == "install" {
		app.optIso64 = opts.InstallOpts.EnableIsolation64
		if opts.InstallOpts.Mode == ModeNativeFCK {
			app.optForceIFEO = false
		} else if opts.InstallOpts.Mode == ModeIFEO {
			app.optForceIFEO = true
		}
	}
	activeGUI = app

	// Load embedded icons from .rsrc (RT_GROUP_ICON ID 1)
	app.hIconBig, _, _ = procLoadImageW.Call(hInst, 1, imageIcon, uintptr(app.s(32)), uintptr(app.s(32)), lrDefaultColor)
	app.hIconSmall, _, _ = procLoadImageW.Call(hInst, 1, imageIcon, uintptr(app.s(16)), uintptr(app.s(16)), lrDefaultColor)

	hCursor, _, _ := procLoadCursorW.Call(0, idcArrow)
	clsName := utf16Ptr("ChronoTridentMainWindow")

	wc := wndClassExW{
		CbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		Style:         0x0003, // CS_HREDRAW | CS_VREDRAW
		LpfnWndProc:   syscall.NewCallback(mainWndProc),
		HInstance:     hInst,
		HIcon:         app.hIconBig,
		HCursor:       hCursor,
		HbrBackground: 0,
		LpszClassName: clsName,
		HIconSm:       app.hIconSmall,
	}
	procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

	const (
		clientW = 640
		clientH = 620
	)
	style := uint32(wsOverlapped | wsCaption | wsSysMenu | wsMinimizeBox | wsClipChildren)
	wr := rect{0, 0, app.s(clientW), app.s(clientH)}
	if procAdjustWindowRectExForDpi.Find() == nil {
		procAdjustWindowRectExForDpi.Call(uintptr(unsafe.Pointer(&wr)), uintptr(style), 0, 0, uintptr(app.dpi))
	} else {
		procAdjustWindowRectEx.Call(uintptr(unsafe.Pointer(&wr)), uintptr(style), 0, 0)
	}
	winW := wr.Right - wr.Left
	winH := wr.Bottom - wr.Top

	scrW, _, _ := procGetSystemMetrics.Call(smCxScreen)
	scrH, _, _ := procGetSystemMetrics.Call(smCyScreen)
	posX := (int32(scrW) - winW) / 2
	posY := (int32(scrH) - winH) / 2
	if posX < 0 {
		posX = 20
	}
	if posY < 0 {
		posY = 20
	}

	hwnd, _, _ := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(clsName)),
		uintptr(unsafe.Pointer(utf16Ptr(app.str.winTitle))),
		uintptr(style),
		uintptr(posX),
		uintptr(posY),
		uintptr(winW),
		uintptr(winH),
		0,
		0,
		hInst,
		0,
	)
	if hwnd == 0 {
		return 1
	}
	app.hwnd = hwnd

	// Apply Windows 11 DWM Dark Titlebar & Rounded Corners
	if app.pal.dark {
		val := int32(1)
		procDwmSetWindowAttribute.Call(hwnd, dwmwaUseImmersiveDarkMode, uintptr(unsafe.Pointer(&val)), 4)
	}
	corner := int32(dwmwcpRound)
	procDwmSetWindowAttribute.Call(hwnd, dwmwaWindowCornerPref, uintptr(unsafe.Pointer(&corner)), 4)

	if app.hIconBig != 0 {
		procSendMessageW.Call(hwnd, wmSetIcon, 1, app.hIconBig)
	}
	if app.hIconSmall != 0 {
		procSendMessageW.Call(hwnd, wmSetIcon, 0, app.hIconSmall)
	}

	procShowWindow.Call(hwnd, 5) // SW_SHOW
	procUpdateWindow.Call(hwnd)

	// Trigger deferred auto-action after UAC elevation
	if opts.AutoAction != "" {
		procPostMessageW.Call(hwnd, wmAppAutoRun, 0, 0)
	}

	var m msgStruct
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}

	app.cleanupGDI()
	return 0
}

func (a *guiApp) initResources(hwnd uintptr) {
	if procGetDpiForWindow.Find() == nil {
		if d, _, _ := procGetDpiForWindow.Call(hwnd); d >= 96 {
			a.dpi = int32(d)
		}
	}

	uiFont := "Segoe UI"
	if a.isZh {
		uiFont = "Microsoft YaHei UI"
	}

	a.fontHeroTitle = createFont("Segoe UI", 16, 700, a.dpi)
	a.fontHeroSub = createFont(uiFont, 9, 400, a.dpi)
	a.fontSection = createFont(uiFont, 10, 600, a.dpi)
	a.fontBody = createFont(uiFont, 9, 400, a.dpi)
	a.fontBodyBold = createFont(uiFont, 9, 600, a.dpi)
	a.fontSmall = createFont(uiFont, 8, 400, a.dpi)
	a.fontMono = createFont("Consolas", 9, 400, a.dpi)

	a.brushBg, _, _ = procCreateSolidBrush.Call(uintptr(a.pal.bg))
	a.brushLogBg, _, _ = procCreateSolidBrush.Call(uintptr(a.pal.logBg))
}

func (a *guiApp) cleanupGDI() {
	for _, h := range []uintptr{
		a.fontHeroTitle, a.fontHeroSub, a.fontSection, a.fontBody,
		a.fontBodyBold, a.fontSmall, a.fontMono, a.brushBg, a.brushLogBg,
	} {
		if h != 0 {
			procDeleteObject.Call(h)
		}
	}
}

func (a *guiApp) createControls(hwnd uintptr) {
	subProc := syscall.NewCallback(hoverSubclassProc)
	makeOwnerBtn := func(id int32, x, y, w, h int32) uintptr {
		hw, _, _ := procCreateWindowExW.Call(
			0,
			uintptr(unsafe.Pointer(utf16Ptr("BUTTON"))),
			uintptr(unsafe.Pointer(utf16Ptr(""))),
			uintptr(wsChild|wsVisible|wsTabStop|bsOwnerDraw),
			uintptr(a.s(x)), uintptr(a.s(y)), uintptr(a.s(w)), uintptr(a.s(h)),
			hwnd, uintptr(id), a.hInstance, 0,
		)
		procSetWindowSubclass.Call(hw, subProc, uintptr(id), 0)
		return hw
	}

	// Top-right language switch button inside Hero banner
	a.hBtnLang = makeOwnerBtn(idBtnLang, 574, 24, 48, 26)

	// Status card refresh button
	a.hBtnRefresh = makeOwnerBtn(idBtnRefresh, 558, 108, 52, 24)

	// Deployment Options custom Fluent checkboxes
	a.hChkCPL = makeOwnerBtn(idChkCPL, 30, 290, 580, 24)
	a.hChkAdv64 = makeOwnerBtn(idChkAdv64, 30, 315, 580, 24)
	a.hChkShortcut = makeOwnerBtn(idChkShortcut, 30, 340, 580, 24)
	a.hChkIso64 = makeOwnerBtn(idChkIso64, 30, 365, 580, 24)

	// Action Bar buttons (total 604px aligned to x=18..622)
	a.hBtnInstall = makeOwnerBtn(idBtnInstall, 18, 404, 152, 40)
	a.hBtnUninstall = makeOwnerBtn(idBtnUninstall, 176, 404, 102, 40)
	a.hBtnScan = makeOwnerBtn(idBtnScan, 284, 404, 120, 40)
	a.hBtnLaunchIE = makeOwnerBtn(idBtnLaunchIE, 410, 404, 102, 40)
	a.hBtnIEOpts = makeOwnerBtn(idBtnIEOpts, 518, 404, 104, 40)

	// Log output multiline EDIT inside console frame (x=22..618, y=462..582)
	a.hEditLog, _, _ = procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(utf16Ptr("EDIT"))),
		uintptr(unsafe.Pointer(utf16Ptr(""))),
		uintptr(wsChild|wsVisible|wsVScroll|esMultiline|esReadOnly|esAutoVScroll),
		uintptr(a.s(24)), uintptr(a.s(464)), uintptr(a.s(592)), uintptr(a.s(116)),
		hwnd, uintptr(idEditLog), a.hInstance, 0,
	)
	procSendMessageW.Call(a.hEditLog, wmSetFont, a.fontMono, 1)
	if a.pal.dark {
		procSetWindowTheme.Call(a.hEditLog, uintptr(unsafe.Pointer(utf16Ptr("DarkMode_Explorer"))), 0)
	}

	// Footer GitHub link button
	a.hBtnGitHub = makeOwnerBtn(idBtnGitHub, 434, 592, 188, 22)

	if a.status.NativeFCKSupported {
		a.pushLog(a.str.logReadyWin10)
	} else {
		a.pushLog(a.str.logReady)
	}
}

func hoverSubclassProc(hwnd, msg, wParam, lParam, uIdSubclass, dwRefData uintptr) uintptr {
	if activeGUI != nil {
		id := int32(uIdSubclass)
		switch msg {
		case wmMouseMove:
			if !activeGUI.hovered[id] {
				activeGUI.hovered[id] = true
				tme := trackMouseEventStruct{
					CbSize:    uint32(unsafe.Sizeof(trackMouseEventStruct{})),
					DwFlags:   tmeLeave,
					HwndTrack: hwnd,
				}
				procTrackMouseEvent.Call(uintptr(unsafe.Pointer(&tme)))
				procInvalidateRect.Call(hwnd, 0, 0)
			}
		case wmMouseLeave:
			if activeGUI.hovered[id] {
				activeGUI.hovered[id] = false
				procInvalidateRect.Call(hwnd, 0, 0)
			}
		}
	}
	ret, _, _ := procDefSubclassProc.Call(hwnd, msg, wParam, lParam)
	return ret
}

func mainWndProc(hwnd, msg, wParam, lParam uintptr) uintptr {
	a := activeGUI
	if a == nil {
		ret, _, _ := procDefWindowProcW.Call(hwnd, msg, wParam, lParam)
		return ret
	}

	switch msg {
	case wmCreate:
		a.hwnd = hwnd
		a.initResources(hwnd)
		a.createControls(hwnd)
		return 0

	case wmEraseBkgnd:
		return 1 // Handled via double-buffered WM_PAINT

	case wmPaint:
		a.onPaint(hwnd)
		return 0

	case wmCtlColorEdit, wmCtlColorStatic:
		if lParam == a.hEditLog {
			hdc := wParam
			procSetTextColor.Call(hdc, uintptr(a.pal.logText))
			procSetBkColor.Call(hdc, uintptr(a.pal.logBg))
			return a.brushLogBg
		}
		return a.brushBg

	case wmDrawItem:
		dis := *(**drawItemStruct)(unsafe.Pointer(&lParam))
		a.onDrawItem(dis)
		return 1

	case wmCommand:
		id := int32(wParam & 0xFFFF)
		code := uint16((wParam >> 16) & 0xFFFF)
		if code == 0 { // BN_CLICKED
			a.onCommand(id)
		}
		return 0

	case wmAppLog:
		a.flushLogs()
		return 0

	case wmAppDone:
		a.setBusy(false)
		a.refreshStatus()
		return 0

	case wmAppAutoRun:
		switch a.startOpts.AutoAction {
		case "install":
			a.startInstall()
		case "uninstall":
			a.startUninstall()
		}
		return 0

	case wmClose:
		procDestroyWindow.Call(hwnd)
		return 0

	case wmDestroy:
		procPostQuitMessage.Call(0)
		return 0
	}

	ret, _, _ := procDefWindowProcW.Call(hwnd, msg, wParam, lParam)
	return ret
}

func (a *guiApp) pushLog(line string) {
	ts := time.Now().Format("15:04:05")
	formatted := fmt.Sprintf("[%s] %s", ts, line)
	a.logMu.Lock()
	a.logQueue = append(a.logQueue, formatted)
	a.logMu.Unlock()
	if a.hwnd != 0 {
		procPostMessageW.Call(a.hwnd, wmAppLog, 0, 0)
	}
}

func (a *guiApp) flushLogs() {
	a.logMu.Lock()
	if len(a.logQueue) == 0 {
		a.logMu.Unlock()
		return
	}
	batch := append([]string(nil), a.logQueue...)
	a.logQueue = a.logQueue[:0]
	a.logMu.Unlock()

	for _, line := range batch {
		if a.logText.Len() > 0 {
			a.logText.WriteString("\r\n")
		}
		a.logText.WriteString(line)
	}
	full := a.logText.String()
	procSetWindowTextW.Call(a.hEditLog, uintptr(unsafe.Pointer(utf16Ptr(full))))
	endPos := uintptr(len(full) + 16)
	procSendMessageW.Call(a.hEditLog, emSetSel, endPos, endPos)
	procSendMessageW.Call(a.hEditLog, emScrollCaret, 0, 0)
}

func (a *guiApp) setBusy(busy bool) {
	a.busy = busy
	en := uintptr(1)
	if busy {
		en = 0
	}
	for _, h := range []uintptr{
		a.hBtnInstall, a.hBtnUninstall, a.hBtnScan, a.hBtnRefresh,
		a.hChkCPL, a.hChkAdv64, a.hChkShortcut, a.hChkIso64,
	} {
		procEnableWindow.Call(h, en)
		procInvalidateRect.Call(h, 0, 0)
	}
}

func (a *guiApp) refreshStatus() {
	a.status = QuerySystemStatus()
	procInvalidateRect.Call(a.hwnd, 0, 0)
	procInvalidateRect.Call(a.hBtnInstall, 0, 0)
	procInvalidateRect.Call(a.hBtnUninstall, 0, 0)
}

func (a *guiApp) toggleLanguage() {
	a.isZh = !a.isZh
	a.str = getStrings(a.isZh)
	procSetWindowTextW.Call(a.hwnd, uintptr(unsafe.Pointer(utf16Ptr(a.str.winTitle))))

	// Rebuild UI fonts for language
	uiFont := "Segoe UI"
	if a.isZh {
		uiFont = "Microsoft YaHei UI"
	}
	for _, h := range []uintptr{a.fontHeroSub, a.fontSection, a.fontBody, a.fontBodyBold, a.fontSmall} {
		if h != 0 {
			procDeleteObject.Call(h)
		}
	}
	a.fontHeroSub = createFont(uiFont, 9, 400, a.dpi)
	a.fontSection = createFont(uiFont, 10, 600, a.dpi)
	a.fontBody = createFont(uiFont, 9, 400, a.dpi)
	a.fontBodyBold = createFont(uiFont, 9, 600, a.dpi)
	a.fontSmall = createFont(uiFont, 8, 400, a.dpi)

	procInvalidateRect.Call(a.hwnd, 0, 0)
	for _, h := range []uintptr{
		a.hBtnLang, a.hBtnRefresh, a.hChkCPL, a.hChkAdv64, a.hChkShortcut, a.hChkIso64,
		a.hBtnInstall, a.hBtnUninstall, a.hBtnScan, a.hBtnLaunchIE, a.hBtnIEOpts, a.hBtnGitHub,
	} {
		procInvalidateRect.Call(h, 0, 0)
	}
}

func (a *guiApp) onCommand(id int32) {
	switch id {
	case idBtnLang:
		a.toggleLanguage()
	case idBtnRefresh:
		a.refreshStatus()
	case idChkCPL:
		if a.status.NativeFCKSupported {
			a.optForceIFEO = !a.optForceIFEO
		} else {
			a.optCPL = !a.optCPL
		}
		procInvalidateRect.Call(a.hChkCPL, 0, 0)
	case idChkAdv64:
		a.optAdv64 = !a.optAdv64
		procInvalidateRect.Call(a.hChkAdv64, 0, 0)
	case idChkShortcut:
		a.optShortcut = !a.optShortcut
		procInvalidateRect.Call(a.hChkShortcut, 0, 0)
	case idChkIso64:
		a.optIso64 = !a.optIso64
		procInvalidateRect.Call(a.hChkIso64, 0, 0)
	case idBtnInstall:
		a.startInstall()
	case idBtnUninstall:
		a.startUninstall()
	case idBtnScan:
		a.startScan()
	case idBtnLaunchIE:
		a.pushLog(a.str.logLaunchIE)
		if err := LaunchInternetExplorer(); err != nil {
			a.pushLog(fmt.Sprintf("[-] %v", err))
		}
	case idBtnIEOpts:
		a.pushLog(a.str.logLaunchOpts)
		if err := LaunchInternetOptions(); err != nil {
			a.pushLog(fmt.Sprintf("[-] %v", err))
		}
	case idBtnGitHub:
		OpenURL("https://github.com/AotianNeo/ChronoTrident")
	}
}

func (a *guiApp) selectedDeployMode() DeployMode {
	if a.status.NativeFCKSupported && !a.optForceIFEO {
		return ModeNativeFCK
	}
	return ModeIFEO
}

func (a *guiApp) buildElevateInstallArgs() string {
	parts := []string{"--gui", "--auto-install"}
	if a.selectedDeployMode() == ModeNativeFCK {
		parts = append(parts, "--mode-fck", "--no-cpl")
	} else {
		parts = append(parts, "--mode-ifeo")
		if a.optCPL || a.status.NativeFCKSupported {
			parts = append(parts, "--with-cpl")
		} else {
			parts = append(parts, "--no-cpl")
		}
	}
	if !a.optAdv64 {
		parts = append(parts, "--no-adv64")
	}
	if a.optIso64 {
		parts = append(parts, "--iso64")
	}
	if !a.optShortcut {
		parts = append(parts, "--no-shortcut")
	}
	return strings.Join(parts, " ")
}

func (a *guiApp) startInstall() {
	if a.busy {
		return
	}
	if !IsElevated() {
		a.pushLog(a.str.logElevating)
		if err := RelaunchElevated(a.buildElevateInstallArgs()); err != nil {
			a.pushLog(a.str.logElevCancel)
			return
		}
		procPostMessageW.Call(a.hwnd, wmClose, 0, 0)
		return
	}

	mode := a.selectedDeployMode()
	hookCPL := a.optCPL
	if a.status.NativeFCKSupported {
		hookCPL = mode == ModeIFEO
	}
	opts := InstallOptions{
		Mode:               mode,
		HookControlPanel:   hookCPL,
		RestoreAdv64Option: a.optAdv64,
		EnableIsolation64:  a.optIso64,
		CreateDesktopIcon:  a.optShortcut,
		Logger:             a.pushLog,
	}
	a.setBusy(true)
	if mode == ModeNativeFCK {
		a.pushLog(a.str.logInstStartFCK)
	} else {
		a.pushLog(a.str.logInstStart)
	}
	go func() {
		err := InstallWithOptions(opts)
		if err != nil {
			a.pushLog(fmt.Sprintf(a.str.logInstFail, err))
		} else {
			a.pushLog(a.str.logInstDone)
		}
		procPostMessageW.Call(a.hwnd, wmAppDone, 0, 0)
	}()
}

func (a *guiApp) startUninstall() {
	if a.busy {
		return
	}
	if !IsElevated() {
		a.pushLog(a.str.logElevating)
		if err := RelaunchElevated("--gui --auto-uninstall"); err != nil {
			a.pushLog(a.str.logElevCancel)
			return
		}
		procPostMessageW.Call(a.hwnd, wmClose, 0, 0)
		return
	}

	opts := UninstallOptions{
		RemoveDesktopIcon: true,
		RemoveInstalled:   true,
		Logger:            a.pushLog,
	}
	a.setBusy(true)
	a.pushLog(a.str.logUninStart)
	go func() {
		err := UninstallWithOptions(opts)
		if err != nil {
			a.pushLog(fmt.Sprintf(a.str.logUninFail, err))
		} else {
			a.pushLog(a.str.logUninDone)
		}
		procPostMessageW.Call(a.hwnd, wmAppDone, 0, 0)
	}()
}

func (a *guiApp) startScan() {
	if a.busy {
		return
	}
	a.setBusy(true)
	a.pushLog(a.str.logScanStart)
	go func() {
		files, targets := RunSystemDiagnostics(a.pushLog)
		a.pushLog(fmt.Sprintf(a.str.logScanDone, files, targets))
		procPostMessageW.Call(a.hwnd, wmAppDone, 0, 0)
	}()
}

// ---------- Double-Buffered Main Window Painting ----------

func (a *guiApp) onPaint(hwnd uintptr) {
	var ps paintStruct
	hdc, _, _ := procBeginPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))
	defer procEndPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))

	var rc rect
	procGetClientRect.Call(hwnd, uintptr(unsafe.Pointer(&rc)))
	w, h := rc.Right-rc.Left, rc.Bottom-rc.Top
	if w <= 0 || h <= 0 {
		return
	}

	memDC, _, _ := procCreateCompatibleDC.Call(hdc)
	memBmp, _, _ := procCreateCompatibleBitmap.Call(hdc, uintptr(w), uintptr(h))
	oldBmp, _, _ := procSelectObject.Call(memDC, memBmp)

	// Window Background
	fillSolidRect(memDC, rc, a.pal.bg)

	// 1. Hero Header Banner (y = 0..86)
	a.drawHeroBanner(memDC, w)

	// 2. Status Card (x = 18..622, y = 100..248)
	a.drawStatusCard(memDC)

	// 3. Deployment Options Card (x = 18..622, y = 260..394)
	a.drawCard(memDC, a.s(18), a.s(260), a.s(622), a.s(394), a.pal.cardBg, a.pal.cardBorder, a.s(10))
	drawLabel(memDC, a.fontSection, a.pal.textPrimary, a.str.secOptions,
		rect{a.s(32), a.s(268), a.s(500), a.s(288)}, dtLeft|dtVCenter|dtSingleLine)

	// 4. Console Card Frame (x = 18..622, y = 456..586)
	a.drawCard(memDC, a.s(18), a.s(456), a.s(622), a.s(586), a.pal.logBg, a.pal.cardBorder, a.s(8))

	// 5. Footer Text (x = 20..428, y = 592..614)
	drawLabel(memDC, a.fontSmall, a.pal.textMuted, a.str.footerHint,
		rect{a.s(20), a.s(592), a.s(430), a.s(614)}, dtLeft|dtVCenter|dtSingleLine)

	procBitBlt.Call(hdc, 0, 0, uintptr(w), uintptr(h), memDC, 0, 0, srcCopy)
	procSelectObject.Call(memDC, oldBmp)
	procDeleteObject.Call(memBmp)
	procDeleteDC.Call(memDC)
}

func (a *guiApp) drawHeroBanner(hdc uintptr, clientW int32) {
	heroH := a.s(86)
	// Smooth horizontal cosmic gradient: #0A182E -> #0D3A76
	steps := int32(48)
	bandW := (clientW + steps - 1) / steps
	for i := int32(0); i < steps; i++ {
		t := float64(i) / float64(steps-1)
		r := uint8(10 + t*5)
		g := uint8(24 + t*34)
		b := uint8(46 + t*72)
		x0 := i * bandW
		x1 := x0 + bandW + 1
		if x1 > clientW {
			x1 = clientW
		}
		fillSolidRect(hdc, rect{x0, 0, x1, heroH}, rgb(r, g, b))
	}
	// Bottom electric cyan accent hairline (2px)
	fillSolidRect(hdc, rect{0, heroH - a.s(2), clientW, heroH}, rgb(32, 168, 245))

	// Draw Trident Emblem Badge on left
	a.drawHeroTridentIcon(hdc, a.s(20), a.s(20), a.s(46))

	// Title + Version/Arch Pill
	drawLabel(hdc, a.fontHeroTitle, rgb(255, 255, 255), "ChronoTrident",
		rect{a.s(78), a.s(16), a.s(265), a.s(46)}, dtLeft|dtVCenter|dtSingleLine)

	badgeTxt := fmt.Sprintf("%s  •  %s", Version, strings.ToUpper(runtime.GOARCH))
	pillRect := rect{a.s(236), a.s(21), a.s(392), a.s(42)}
	a.drawCard(hdc, pillRect.Left, pillRect.Top, pillRect.Right, pillRect.Bottom, rgb(18, 72, 134), rgb(56, 189, 248), a.s(10))
	drawLabel(hdc, a.fontSmall, rgb(186, 230, 253), badgeTxt, pillRect, dtCenter|dtVCenter|dtSingleLine|dtEndEllipsis)

	// Subtitle
	drawLabel(hdc, a.fontHeroSub, rgb(186, 214, 242), a.str.subtitle,
		rect{a.s(78), a.s(48), a.s(560), a.s(70)}, dtLeft|dtVCenter|dtSingleLine)
}

func (a *guiApp) drawHeroTridentIcon(hdc uintptr, x, y, size int32) {
	// Glowing rounded squircle frame
	a.drawCard(hdc, x, y, x+size, y+size, rgb(12, 42, 86), rgb(56, 189, 248), size/4)

	cx := x + size/2
	penW := a.s(2)
	if penW < 1 {
		penW = 1
	}
	pen, _, _ := procCreatePen.Call(psSolid, uintptr(penW), uintptr(rgb(230, 246, 255)))
	oldPen, _, _ := procSelectObject.Call(hdc, pen)

	// Center shaft
	moveLine(hdc, cx, y+size*22/100, cx, y+size*80/100)
	// Crossbar
	moveLine(hdc, x+size*26/100, y+size*54/100, x+size*74/100, y+size*54/100)
	// Left & right prongs
	moveLine(hdc, x+size*26/100, y+size*30/100, x+size*26/100, y+size*54/100)
	moveLine(hdc, x+size*74/100, y+size*30/100, x+size*74/100, y+size*54/100)

	// Center arrowhead triangle
	brush, _, _ := procCreateSolidBrush.Call(uintptr(rgb(230, 246, 255)))
	oldBrush, _, _ := procSelectObject.Call(hdc, brush)
	pts := [3]point{
		{cx, y + size*15/100},
		{cx - size*9/100, y + size*29/100},
		{cx + size*9/100, y + size*29/100},
	}
	procPolygon.Call(hdc, uintptr(unsafe.Pointer(&pts[0])), 3)

	procSelectObject.Call(hdc, oldBrush)
	procSelectObject.Call(hdc, oldPen)
	procDeleteObject.Call(brush)
	procDeleteObject.Call(pen)
}

func (a *guiApp) drawStatusCard(hdc uintptr) {
	a.drawCard(hdc, a.s(18), a.s(98), a.s(622), a.s(248), a.pal.cardBg, a.pal.cardBorder, a.s(10))

	// Section header
	drawLabel(memSafe(hdc), a.fontSection, a.pal.textPrimary, a.str.secStatus,
		rect{a.s(32), a.s(108), a.s(310), a.s(132)}, dtLeft|dtVCenter|dtSingleLine)

	// Elevation badge pill (next to Refresh button)
	badgeBg, badgeTxtCol, badgeText := a.pal.amberBg, a.pal.amberText, a.str.badgeStdUser
	badgeDot := a.pal.amberDot
	badgeLeft := a.s(354)
	if a.status.IsAdmin {
		badgeBg, badgeTxtCol, badgeText = a.pal.greenBg, a.pal.greenText, a.str.badgeAdmin
		badgeDot = a.pal.greenDot
		badgeLeft = a.s(438)
	}
	badgeRect := rect{badgeLeft, a.s(109), a.s(548), a.s(131)}
	a.drawCard(hdc, badgeRect.Left, badgeRect.Top, badgeRect.Right, badgeRect.Bottom, badgeBg, badgeBg, a.s(10))
	drawDot(hdc, badgeRect.Left+a.s(10), (badgeRect.Top+badgeRect.Bottom)/2, a.s(3), badgeDot)
	drawLabel(hdc, a.fontSmall, badgeTxtCol, badgeText,
		rect{badgeRect.Left + a.s(18), badgeRect.Top, badgeRect.Right - a.s(6), badgeRect.Bottom}, dtLeft|dtVCenter|dtSingleLine)

	// OS + Arch info bar
	drawLabel(hdc, a.fontSmall, a.pal.textMuted, a.str.lblOS+":",
		rect{a.s(32), a.s(138), a.s(90), a.s(158)}, dtLeft|dtVCenter|dtSingleLine)
	drawLabel(hdc, a.fontBodyBold, a.pal.textPrimary, a.status.OSName,
		rect{a.s(90), a.s(138), a.s(348), a.s(158)}, dtLeft|dtVCenter|dtSingleLine|dtEndEllipsis)

	drawLabel(hdc, a.fontSmall, a.pal.textMuted, a.str.lblArch+":",
		rect{a.s(356), a.s(138), a.s(422), a.s(158)}, dtLeft|dtVCenter|dtSingleLine)
	drawLabel(hdc, a.fontBodyBold, a.pal.textPrimary, a.status.Arch,
		rect{a.s(422), a.s(138), a.s(612), a.s(158)}, dtLeft|dtVCenter|dtSingleLine|dtEndEllipsis)

	// Horizontal divider
	fillSolidRect(hdc, rect{a.s(32), a.s(165), a.s(608), a.s(166)}, a.pal.divider)

	// 2x2 Status telemetry grid
	ieLabel := a.str.itemIEHook
	ieDot, ieTxt := a.pal.grayDot, a.str.stNotInst
	if a.status.IEHookInstalled && a.status.InstalledBinaryExists {
		ieDot, ieTxt = a.pal.greenDot, a.str.stActive
	} else if a.status.NativeFCKSupported {
		ieLabel = a.str.itemNativeFCK
		if a.status.FCKEnabled {
			ieDot, ieTxt = a.pal.greenDot, a.str.stActiveNoHook
		} else {
			ieDot, ieTxt = a.pal.grayDot, a.str.stNotConfig
		}
	} else if a.status.IEHookInstalled {
		ieDot, ieTxt = a.pal.amberDot, a.str.stActive
	}

	cplDot, cplTxt := a.pal.grayDot, a.str.stDisabled
	if a.status.CPLHookInstalled {
		cplDot, cplTxt = a.pal.greenDot, a.str.stEnabled
	} else if a.status.NativeFCKSupported && a.status.FCKEnabled {
		cplDot, cplTxt = a.pal.greenDot, a.str.stRestoredNative
	}

	edgeDot, edgeTxt := a.pal.grayDot, a.str.stNotConfig
	if a.status.EdgePolicyLocked && !a.status.EdgeBHOPresent {
		edgeDot, edgeTxt = a.pal.greenDot, a.str.stNeutralized
	} else if a.status.EdgeBHOPresent {
		edgeDot, edgeTxt = a.pal.amberDot, a.str.stBHOPresent
	}

	advDot, advTxt := a.pal.grayDot, a.str.stHidden
	if a.status.Adv64OptionPresent {
		advDot, advTxt = a.pal.greenDot, a.str.stRestored
	}

	a.drawStatusItem(hdc, a.s(32), a.s(176), a.s(280), ieLabel, ieTxt, ieDot)
	a.drawStatusItem(hdc, a.s(330), a.s(176), a.s(280), a.str.itemCPLHook, cplTxt, cplDot)
	a.drawStatusItem(hdc, a.s(32), a.s(210), a.s(280), a.str.itemEdgeGuard, edgeTxt, edgeDot)
	a.drawStatusItem(hdc, a.s(330), a.s(210), a.s(280), a.str.itemAdv64, advTxt, advDot)
}

func memSafe(hdc uintptr) uintptr { return hdc }

func (a *guiApp) drawStatusItem(hdc uintptr, x, y, w int32, label, val string, dotColor uint32) {
	cy := y + a.s(12)
	drawDot(hdc, x+a.s(5), cy, a.s(4), dotColor)
	drawLabel(hdc, a.fontBody, a.pal.textMuted, label,
		rect{x + a.s(16), y, x + w*60/100, y + a.s(24)}, dtLeft|dtVCenter|dtSingleLine|dtEndEllipsis)
	drawLabel(hdc, a.fontBodyBold, a.pal.textPrimary, val,
		rect{x + w*60/100, y, x + w, y + a.s(24)}, dtRight|dtVCenter|dtSingleLine|dtEndEllipsis)
}

// ---------- Owner-Drawn Fluent Buttons & Checkboxes ----------

func (a *guiApp) onDrawItem(dis *drawItemStruct) {
	rc := dis.RcItem
	w, h := rc.Right-rc.Left, rc.Bottom-rc.Top
	if w <= 0 || h <= 0 {
		return
	}

	memDC, _, _ := procCreateCompatibleDC.Call(dis.HDC)
	memBmp, _, _ := procCreateCompatibleBitmap.Call(dis.HDC, uintptr(w), uintptr(h))
	oldBmp, _, _ := procSelectObject.Call(memDC, memBmp)

	local := rect{0, 0, w, h}
	id := int32(dis.CtlID)
	pressed := (dis.ItemState & odsSelected) != 0
	disabled := (dis.ItemState & odsDisabled) != 0
	hover := a.hovered[id] && !disabled

	switch id {
	case idChkCPL, idChkAdv64, idChkShortcut, idChkIso64:
		checked, text := a.checkboxInfo(id)
		a.drawFluentCheckbox(memDC, local, checked, hover, disabled, text)

	case idBtnLang:
		// Translucent glass button on Hero header
		bg := rgb(18, 66, 124)
		border := rgb(56, 165, 232)
		if pressed {
			bg = rgb(12, 48, 96)
		} else if hover {
			bg = rgb(26, 86, 156)
		}
		fillSolidRect(memDC, local, rgb(14, 52, 108))
		a.drawCard(memDC, 0, 0, w, h, bg, border, a.s(6))
		drawLabel(memDC, a.fontBodyBold, rgb(235, 246, 255), a.str.langBtn, local, dtCenter|dtVCenter|dtSingleLine)

	case idBtnRefresh:
		fillSolidRect(memDC, local, a.pal.cardBg)
		bg := a.pal.secBtnBg
		if disabled {
			bg = a.pal.disabledBg
		} else if pressed {
			bg = a.pal.secBtnPressed
		} else if hover {
			bg = a.pal.secBtnHover
		}
		txtCol := a.pal.textPrimary
		if disabled {
			txtCol = a.pal.disabledText
		}
		a.drawCard(memDC, 0, 0, w, h, bg, a.pal.secBtnBorder, a.s(6))
		drawLabel(memDC, a.fontSmall, txtCol, a.str.btnRefresh, local, dtCenter|dtVCenter|dtSingleLine)

	case idBtnInstall:
		fillSolidRect(memDC, local, a.pal.bg)
		bg := a.pal.accent
		txtCol := rgb(255, 255, 255)
		if disabled {
			bg = a.pal.disabledBg
			txtCol = a.pal.disabledText
		} else if pressed {
			bg = a.pal.accentPressed
		} else if hover {
			bg = a.pal.accentHover
		}
		a.drawCard(memDC, 0, 0, w, h, bg, bg, a.s(8))
		lbl := a.str.btnInstall
		if a.status.IsProtectionActive() {
			lbl = a.str.btnUpgrade
		}
		if !a.status.IsAdmin && !disabled {
			a.drawMiniShield(memDC, a.s(26), (h-a.s(14))/2, a.s(12), a.s(14))
			drawLabel(memDC, a.fontBodyBold, txtCol, lbl, rect{a.s(36), 0, w - a.s(10), h}, dtCenter|dtVCenter|dtSingleLine)
		} else {
			drawLabel(memDC, a.fontBodyBold, txtCol, lbl, local, dtCenter|dtVCenter|dtSingleLine)
		}

	case idBtnUninstall:
		fillSolidRect(memDC, local, a.pal.bg)
		bg := a.pal.secBtnBg
		border := a.pal.dangerBorder
		txtCol := a.pal.dangerText
		if disabled {
			bg = a.pal.disabledBg
			border = a.pal.secBtnBorder
			txtCol = a.pal.disabledText
		} else if pressed || hover {
			bg = a.pal.dangerHoverBg
		}
		a.drawCard(memDC, 0, 0, w, h, bg, border, a.s(8))
		if !a.status.IsAdmin && !disabled {
			a.drawMiniShield(memDC, a.s(10), (h-a.s(12))/2, a.s(10), a.s(12))
			drawLabel(memDC, a.fontBodyBold, txtCol, a.str.btnUninstall, rect{a.s(20), 0, w - a.s(4), h}, dtCenter|dtVCenter|dtSingleLine)
		} else {
			drawLabel(memDC, a.fontBodyBold, txtCol, a.str.btnUninstall, local, dtCenter|dtVCenter|dtSingleLine)
		}

	case idBtnScan, idBtnLaunchIE, idBtnIEOpts:
		fillSolidRect(memDC, local, a.pal.bg)
		bg := a.pal.secBtnBg
		txtCol := a.pal.textPrimary
		if disabled {
			bg = a.pal.disabledBg
			txtCol = a.pal.disabledText
		} else if pressed {
			bg = a.pal.secBtnPressed
		} else if hover {
			bg = a.pal.secBtnHover
		}
		a.drawCard(memDC, 0, 0, w, h, bg, a.pal.secBtnBorder, a.s(8))
		lbl := a.str.btnScan
		if id == idBtnLaunchIE {
			lbl = a.str.btnLaunchIE
		} else if id == idBtnIEOpts {
			lbl = a.str.btnIEOpts
		}
		drawLabel(memDC, a.fontBodyBold, txtCol, lbl, local, dtCenter|dtVCenter|dtSingleLine)

	case idBtnGitHub:
		fillSolidRect(memDC, local, a.pal.bg)
		col := a.pal.accent
		if hover {
			col = a.pal.accentHover
		}
		drawLabel(memDC, a.fontSmall, col, "GitHub: AotianNeo/ChronoTrident ↗", local, dtRight|dtVCenter|dtSingleLine)
	}

	procBitBlt.Call(dis.HDC, uintptr(rc.Left), uintptr(rc.Top), uintptr(w), uintptr(h), memDC, 0, 0, srcCopy)
	procSelectObject.Call(memDC, oldBmp)
	procDeleteObject.Call(memBmp)
	procDeleteDC.Call(memDC)
}

func (a *guiApp) checkboxInfo(id int32) (bool, string) {
	switch id {
	case idChkCPL:
		if a.status.NativeFCKSupported {
			return a.optForceIFEO, a.str.chkForceIFEO
		}
		return a.optCPL, a.str.chkCPL
	case idChkAdv64:
		return a.optAdv64, a.str.chkAdv64
	case idChkShortcut:
		return a.optShortcut, a.str.chkShortcut
	case idChkIso64:
		return a.optIso64, a.str.chkIso64
	}
	return false, ""
}

func (a *guiApp) drawFluentCheckbox(hdc uintptr, rc rect, checked, hover, disabled bool, text string) {
	bg := a.pal.cardBg
	if hover {
		bg = a.pal.chkHoverBg
	}
	fillSolidRect(hdc, rc, a.pal.cardBg)
	if hover {
		a.drawCard(hdc, 0, 0, rc.Right, rc.Bottom, bg, bg, a.s(5))
	}

	boxSz := a.s(15)
	bx := a.s(4)
	by := (rc.Bottom - boxSz) / 2

	boxFill := a.pal.cardBg
	boxBorder := a.pal.chkBorder
	if checked {
		boxFill = a.pal.accent
		boxBorder = a.pal.accent
		if disabled {
			boxFill = a.pal.disabledText
			boxBorder = a.pal.disabledText
		}
	} else if hover {
		boxBorder = a.pal.accent
	}
	a.drawCard(hdc, bx, by, bx+boxSz, by+boxSz, boxFill, boxBorder, a.s(4))

	if checked {
		penW := a.s(2)
		if penW < 1 {
			penW = 1
		}
		pen, _, _ := procCreatePen.Call(psSolid, uintptr(penW), uintptr(rgb(255, 255, 255)))
		oldPen, _, _ := procSelectObject.Call(hdc, pen)
		p1x, p1y := bx+boxSz*22/100, by+boxSz*52/100
		p2x, p2y := bx+boxSz*43/100, by+boxSz*74/100
		p3x, p3y := bx+boxSz*80/100, by+boxSz*30/100
		moveLine(hdc, p1x, p1y, p2x, p2y)
		moveLine(hdc, p2x, p2y, p3x, p3y)
		procSelectObject.Call(hdc, oldPen)
		procDeleteObject.Call(pen)
	}

	txtCol := a.pal.textPrimary
	if disabled {
		txtCol = a.pal.disabledText
	}
	drawLabel(hdc, a.fontBody, txtCol, text,
		rect{bx + boxSz + a.s(8), 0, rc.Right - a.s(4), rc.Bottom}, dtLeft|dtVCenter|dtSingleLine|dtEndEllipsis)
}

func (a *guiApp) drawMiniShield(hdc uintptr, x, y, w, h int32) {
	pts := [6]point{
		{x + w/2, y},
		{x + w, y + h*22/100},
		{x + w*86/100, y + h*70/100},
		{x + w/2, y + h},
		{x + w*14/100, y + h*70/100},
		{x, y + h*22/100},
	}
	brush, _, _ := procCreateSolidBrush.Call(uintptr(rgb(250, 204, 21)))
	pen, _, _ := procCreatePen.Call(psSolid, 1, uintptr(rgb(255, 255, 255)))
	oldB, _, _ := procSelectObject.Call(hdc, brush)
	oldP, _, _ := procSelectObject.Call(hdc, pen)
	procPolygon.Call(hdc, uintptr(unsafe.Pointer(&pts[0])), 6)
	procSelectObject.Call(hdc, oldB)
	procSelectObject.Call(hdc, oldP)
	procDeleteObject.Call(brush)
	procDeleteObject.Call(pen)
}

func (a *guiApp) drawCard(hdc uintptr, x1, y1, x2, y2 int32, fillCol, borderCol uint32, radius int32) {
	brush, _, _ := procCreateSolidBrush.Call(uintptr(fillCol))
	pen, _, _ := procCreatePen.Call(psSolid, 1, uintptr(borderCol))
	oldB, _, _ := procSelectObject.Call(hdc, brush)
	oldP, _, _ := procSelectObject.Call(hdc, pen)
	procRoundRect.Call(hdc, uintptr(x1), uintptr(y1), uintptr(x2), uintptr(y2), uintptr(radius), uintptr(radius))
	procSelectObject.Call(hdc, oldB)
	procSelectObject.Call(hdc, oldP)
	procDeleteObject.Call(brush)
	procDeleteObject.Call(pen)
}

func fillSolidRect(hdc uintptr, r rect, col uint32) {
	brush, _, _ := procCreateSolidBrush.Call(uintptr(col))
	procFillRect.Call(hdc, uintptr(unsafe.Pointer(&r)), brush)
	procDeleteObject.Call(brush)
}

func drawDot(hdc uintptr, cx, cy, rad int32, col uint32) {
	brush, _, _ := procCreateSolidBrush.Call(uintptr(col))
	nPen, _, _ := procGetStockObject.Call(nullPen)
	oldB, _, _ := procSelectObject.Call(hdc, brush)
	oldP, _, _ := procSelectObject.Call(hdc, nPen)
	procEllipse.Call(hdc, uintptr(cx-rad), uintptr(cy-rad), uintptr(cx+rad+1), uintptr(cy+rad+1))
	procSelectObject.Call(hdc, oldB)
	procSelectObject.Call(hdc, oldP)
	procDeleteObject.Call(brush)
}

func moveLine(hdc uintptr, x1, y1, x2, y2 int32) {
	procMoveToEx.Call(hdc, uintptr(x1), uintptr(y1), 0)
	procLineTo.Call(hdc, uintptr(x2), uintptr(y2))
}

func drawLabel(hdc, font uintptr, col uint32, text string, r rect, flags uint32) {
	oldF, _, _ := procSelectObject.Call(hdc, font)
	procSetBkMode.Call(hdc, transparent)
	procSetTextColor.Call(hdc, uintptr(col))
	u := syscall.StringToUTF16(text)
	if len(u) > 0 {
		procDrawTextW.Call(hdc, uintptr(unsafe.Pointer(&u[0])), uintptr(len(u)-1), uintptr(unsafe.Pointer(&r)), uintptr(flags|dtNoPrefix))
	}
	procSelectObject.Call(hdc, oldF)
}
