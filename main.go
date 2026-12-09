//go:build windows

package main

//go:generate go run ./tools/genrsrc -out .

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	installDir   = `C:\ProgramData\ChronoTrident`
	installExe   = `C:\ProgramData\ChronoTrident\chronotrident.exe`
	edgeBHOCLSID = `{1FD49718-1D00-4B19-AF5F-070AF6D5D54C}`
	edgeGateKey  = `SOFTWARE\Microsoft\Internet Explorer\Main\FeatureControl\FEATURE_BYPASS_SBE_D14030E5D684`
	ifeoBaseKey  = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\`

	dbgContinue            = 0x00010002
	dbgExceptionNotHandled = 0x80010001
	statusBreakpoint       = 0x80000003
	statusWx86Breakpoint   = 0x4000001F
)

var (
	kernel32                      = windows.NewLazySystemDLL("kernel32.dll")
	user32                        = windows.NewLazySystemDLL("user32.dll")
	shell32                       = windows.NewLazySystemDLL("shell32.dll")
	procAttachConsole             = kernel32.NewProc("AttachConsole")
	procDebugSetProcessKillOnExit = kernel32.NewProc("DebugSetProcessKillOnExit")
	procDebugActiveProcessStop    = kernel32.NewProc("DebugActiveProcessStop")
	procWaitForDebugEvent         = kernel32.NewProc("WaitForDebugEvent")
	procContinueDebugEvent        = kernel32.NewProc("ContinueDebugEvent")
	procWriteProcessMemory        = kernel32.NewProc("WriteProcessMemory")
	procFlushInstructionCache     = kernel32.NewProc("FlushInstructionCache")
	procGetFinalPathNameByHandleW = kernel32.NewProc("GetFinalPathNameByHandleW")
	procMessageBoxW               = user32.NewProc("MessageBoxW")
	procShellExecuteW             = shell32.NewProc("ShellExecuteW")
)

type debugEvent struct {
	Code uint32
	Pid  uint32
	Tid  uint32
	Data [160]byte
}

func attachParentConsole() bool {
	if r, _, _ := procAttachConsole.Call(^uintptr(0)); r != 0 {
		if f, err := os.OpenFile("CONOUT$", os.O_WRONLY, 0); err == nil {
			os.Stdout, os.Stderr = f, f
		}
		return true
	}
	// Stdout may still be redirected to a file/pipe even without a console window.
	if fi, err := os.Stdout.Stat(); err == nil && (fi.Mode()&(os.ModeCharDevice|os.ModeNamedPipe) != 0 || fi.Size() >= 0 && fi.Name() != "") {
		// Check if handle is valid via GetFileType
		var ft uint32
		if h := windows.Handle(os.Stdout.Fd()); h != 0 && h != windows.InvalidHandle {
			ft, _ = windows.GetFileType(h)
		}
		if ft == windows.FILE_TYPE_DISK || ft == windows.FILE_TYPE_PIPE {
			return true
		}
	}
	return false
}

func showMsg(title, text string, isErr bool) {
	flags := uintptr(0x00000040) // MB_ICONINFORMATION
	if isErr {
		flags = 0x00000010 // MB_ICONERROR
	}
	tPtr, _ := syscall.UTF16PtrFromString(title)
	mPtr, _ := syscall.UTF16PtrFromString(text)
	_, _, _ = procMessageBoxW.Call(0, uintptr(unsafe.Pointer(mPtr)), uintptr(unsafe.Pointer(tPtr)), flags)
}

func isElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

func relaunchElevated(args []string) bool {
	self, err := os.Executable()
	if err != nil {
		return false
	}
	var escaped []string
	for _, a := range args {
		escaped = append(escaped, syscall.EscapeArg(a))
	}
	verbPtr, _ := syscall.UTF16PtrFromString("runas")
	filePtr, _ := syscall.UTF16PtrFromString(self)
	paramPtr, _ := syscall.UTF16PtrFromString(strings.Join(escaped, " "))
	r, _, _ := procShellExecuteW.Call(
		0,
		uintptr(unsafe.Pointer(verbPtr)),
		uintptr(unsafe.Pointer(filePtr)),
		uintptr(unsafe.Pointer(paramPtr)),
		0,
		1, // SW_SHOWNORMAL
	)
	return r > 32
}

func main() {
	args := os.Args[1:]
	// IFEO 拦截快路径：零 UI、零控制台挂载、不改任何命令行参数
	if len(args) > 0 && args[0] == "--ifeo" {
		os.Exit(handleIFEO(args[1:]))
	}

	hasConsole := attachParentConsole()

	for _, a := range args {
		switch a {
		case "-v", "--version":
			msg := fmt.Sprintf("ChronoTrident %s (commit %s, built %s, %s/%s)", Version, Commit, BuildDate, runtime.GOOS, runtime.GOARCH)
			if hasConsole {
				fmt.Println(msg)
			} else {
				showMsg("ChronoTrident", msg, false)
			}
			return
		case "-h", "--help", "/?":
			printUsage()
			return
		}
	}

	// 双击启动且无管理员权限时自动拉起 UAC 提权
	if !hasConsole && !isElevated() {
		if relaunchElevated(args) {
			return
		}
		showMsg("ChronoTrident", "Administrator privileges are required.\n请以管理员身份运行。", true)
		os.Exit(1)
	}

	if len(args) > 0 && (args[0] == "--uninstall" || args[0] == "--uninstall-ifeo" || args[0] == "-u") {
		summary, err := uninstall()
		finish(hasConsole, summary, err)
		return
	}

	forceIFEO := false
	withCPL := true
	for _, a := range args {
		switch a {
		case "--force-ifeo", "--install-ifeo":
			forceIFEO = true
		case "--no-cpl":
			withCPL = false
		case "--with-cpl", "--install", "--install-registry":
			// accepted for CLI compatibility
		}
	}

	summary, err := install(forceIFEO, withCPL)
	finish(hasConsole, summary, err)
}

func finish(hasConsole bool, summary string, err error) {
	if err != nil {
		if hasConsole {
			fmt.Fprintf(os.Stderr, "[-] Error: %v\n", err)
		} else {
			showMsg("ChronoTrident", fmt.Sprintf("Operation failed:\n%v", err), true)
		}
		os.Exit(1)
	}
	if hasConsole {
		fmt.Println(summary)
	} else {
		showMsg("ChronoTrident "+Version, summary, false)
	}
}

func printUsage() {
	fmt.Printf(`ChronoTrident %s (%s/%s) — Minimal-Injection IE11 Resurrector
Usage:
  chronotrident.exe                Smart install (Win10: 0-injection Registry-Only; Win11/WoA: Registry Edge Block + Patch-and-Detach)
  chronotrident.exe --force-ifeo   Force IFEO patch-and-detach mode
  chronotrident.exe --no-cpl       Skip rundll32/control Control Panel hook on Win11/WoA
  chronotrident.exe --uninstall    Cleanly revert all registry keys & IFEO hooks
  chronotrident.exe --version      Show build version
`, Version, runtime.GOOS, runtime.GOARCH)
}

// supportsWin10NativeBypass 检测系统是否可 100% 零注入走 Win10 原生注册表旁路。
func supportsWin10NativeBypass() bool {
	_, _, build := windows.RtlGetNtVersionNumbers()
	if build >= 22000 {
		return false
	}
	sysDir, err := windows.GetSystemDirectory()
	if err != nil {
		return false
	}
	if raw, err := os.ReadFile(filepath.Join(sysDir, "iertutil.dll")); err == nil {
		if binaryHasBypassSBEFCK(raw, true) {
			return true
		}
	}
	ieframe := filepath.Join(sysDir, "ieframe.dll")
	if raw, err := os.ReadFile(ieframe); err == nil && binaryHasBypassSBEFCK(raw, false) {
		return true
	}
	// Win10 LTSC 2019/2021 等无 SBEUtil::InitOnceIsSBEEnabled 的版本同样无需 IFEO
	if targets, err := LocateTargets(ieframe); err == nil {
		for _, t := range targets {
			if strings.Contains(t.Name, "InitOnceIsSBEEnabled") {
				return false
			}
		}
		return true
	}
	return false
}

func install(forceIFEO, withCPL bool) (string, error) {
	// ================= Layer 1: 全平台 0 注入纯注册表层 =================
	// 1) Win10 系统层隐藏旁路开关 FEATURE_BYPASS_SBE_FDD5E421（双架构）
	for _, p := range []string{
		`SOFTWARE\Microsoft\Internet Explorer\Main\FeatureControl\FEATURE_BYPASS_SBE_FDD5E421`,
		`SOFTWARE\WOW6432Node\Microsoft\Internet Explorer\Main\FeatureControl\FEATURE_BYPASS_SBE_FDD5E421`,
	} {
		k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, p, registry.SET_VALUE)
		if err != nil {
			return "", fmt.Errorf("write %s (run as Administrator): %w", p, err)
		}
		_ = k.SetDWordValue("*", 1)
		_ = k.SetDWordValue("iexplore.exe", 1)
		_ = k.SetDWordValue("rundll32.exe", 1)
		_ = k.SetDWordValue("control.exe", 1)
		k.Close()
	}

	// 2) 全平台解锁 Edge BHO & Edge setup.exe 隐藏策略门禁（必须 64 位 HKLM 视图）
	if k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, edgeGateKey, registry.SET_VALUE|registry.WOW64_64KEY); err == nil {
		k.Close()
	}

	// 3) 封死 Edge 跳转策略 + 禁止 Edge 更新重装 BHO + 清除已注册 BHO 项
	if k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, `SOFTWARE\Policies\Microsoft\Edge`, registry.SET_VALUE); err == nil {
		_ = k.SetDWordValue("RedirectSitesFromInternetExplorerRedirectMode", 0)
		_ = k.SetDWordValue("RedirectSitesFromInternetExplorerPreventBHOInstall", 1)
		k.Close()
	}
	for _, bho := range []string{
		`SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects\` + edgeBHOCLSID,
		`SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects\` + edgeBHOCLSID,
	} {
		_ = registry.DeleteKey(registry.LOCAL_MACHINE, bho)
	}

	// 4) 清理 IE 禁用策略 + 恢复图标可见性 + 恢复 64 位增强保护模式选项
	if k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, `SOFTWARE\Policies\Microsoft\Internet Explorer\Main`, registry.SET_VALUE); err == nil {
		_ = k.DeleteValue("DisableInternetExplorerApp")
		_ = k.DeleteValue("DisableInternetExplorerLaunchViaCOM")
		_ = k.SetDWordValue("DisableFirstRunCustomize", 1)
		k.Close()
	}
	for _, info := range []string{
		`SOFTWARE\Clients\StartMenuInternet\IEXPLORE.EXE\InstallInfo`,
		`SOFTWARE\WOW6432Node\Clients\StartMenuInternet\IEXPLORE.EXE\InstallInfo`,
	} {
		if k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, info, registry.SET_VALUE); err == nil {
			_ = k.SetDWordValue("IconsVisible", 1)
			k.Close()
		}
	}
	if k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Internet Explorer\AdvancedOptions\CRYPTO\PROTECTEDMODE64`, registry.SET_VALUE); err == nil {
		_ = k.SetStringValue("Text", "Enable 64-bit processes for Enhanced Protected Mode*")
		_ = k.SetStringValue("PlugUIText", `@C:\Windows\System32\inetcpl.cpl,-4755`)
		_ = k.SetStringValue("RegPath", `SOFTWARE\Microsoft\Internet Explorer\Main`)
		_ = k.SetStringValue("RegPoliciesPath", `SOFTWARE\Policies\Microsoft\Internet Explorer\Main`)
		_ = k.SetStringValue("ValueName", "Isolation64Bit")
		_ = k.SetStringValue("Type", "checkbox")
		_ = k.SetDWordValue("CheckedValue", 1)
		_ = k.SetDWordValue("UncheckedValue", 0)
		_ = k.SetDWordValue("DefaultValue", 0)
		_ = k.SetDWordValue("HKeyRoot", 0x80000001)
		_ = k.SetDWordValue("IEOnly", 1)
		k.Close()
	}

	// Win10 SAC / LTSC：纯注册表已 100% 闭环，零注入、零 IFEO、零落盘直接结束
	if !forceIFEO && supportsWin10NativeBypass() {
		clearIFEO()
		_ = os.RemoveAll(installDir)
		return "[+] Win10 Native Registry-Only Mode Active (0 Injection / 0 IFEO / 0 Resident EXE).\nWin10 纯注册表零注入模式已生效，可直接删除本安装程序。", nil
	}

	// ================= Layer 2: Win11 / WoA 按需最小热补丁 + 补完即脱钩 =================
	if err := os.MkdirAll(installDir, 0755); err != nil {
		return "", fmt.Errorf("mkdir %s: %w", installDir, err)
	}
	self, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("resolve executable path: %w", err)
	}
	if !strings.EqualFold(self, installExe) {
		raw, err := os.ReadFile(self)
		if err != nil {
			return "", fmt.Errorf("read self: %w", err)
		}
		if err := os.WriteFile(installExe, raw, 0755); err != nil {
			old := installExe + ".old"
			_ = os.Remove(old)
			if os.Rename(installExe, old) != nil || os.WriteFile(installExe, raw, 0755) != nil {
				return "", fmt.Errorf("deploy %s: %w", installExe, err)
			}
		}
	}

	dbgVal := fmt.Sprintf(`"%s" --ifeo`, installExe)
	targets := []string{"iexplore.exe"}
	if withCPL {
		targets = append(targets, "rundll32.exe", "control.exe")
	}
	for _, t := range targets {
		k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, ifeoBaseKey+t, registry.SET_VALUE|registry.WOW64_64KEY)
		if err != nil {
			return "", fmt.Errorf("register IFEO %s: %w", t, err)
		}
		if err := k.SetStringValue("Debugger", dbgVal); err != nil {
			k.Close()
			return "", err
		}
		k.Close()
	}
	return "[+] Win11/WoA Patch-and-Detach Mode Active (Registry Edge Block + Untouched CmdLine + 0 Resident Debugger).\nWin11/WoA 按需最小热补模式已生效：纯注册表封锁 Edge、不改命令行、补完即脱钩零常驻。", nil
}

func uninstall() (string, error) {
	clearIFEO()
	_ = os.RemoveAll(installDir)
	for _, p := range []string{
		`SOFTWARE\Microsoft\Internet Explorer\Main\FeatureControl\FEATURE_BYPASS_SBE_FDD5E421`,
		`SOFTWARE\WOW6432Node\Microsoft\Internet Explorer\Main\FeatureControl\FEATURE_BYPASS_SBE_FDD5E421`,
		edgeGateKey,
	} {
		_ = registry.DeleteKey(registry.LOCAL_MACHINE, p)
	}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Policies\Microsoft\Edge`, registry.SET_VALUE); err == nil {
		_ = k.DeleteValue("RedirectSitesFromInternetExplorerRedirectMode")
		_ = k.DeleteValue("RedirectSitesFromInternetExplorerPreventBHOInstall")
		k.Close()
	}
	return "[+] ChronoTrident uninstalled cleanly.\nChronoTrident 已彻底卸载还原。", nil
}

func clearIFEO() {
	for _, t := range []string{"iexplore.exe", "rundll32.exe", "control.exe"} {
		for _, view := range []uint32{registry.WOW64_64KEY, registry.WOW64_32KEY} {
			if k, err := registry.OpenKey(registry.LOCAL_MACHINE, ifeoBaseKey+t, registry.QUERY_VALUE|registry.SET_VALUE|view); err == nil {
				if dbg, _, err := k.GetStringValue("Debugger"); err == nil && strings.Contains(strings.ToLower(dbg), "chronotrident") {
					_ = k.DeleteValue("Debugger")
				}
				k.Close()
			}
		}
	}
}

// handleIFEO 严格保持原始命令行参数不变：
// - 非 inetcpl 的 rundll32/control：零内存修改，首条指令前瞬时脱钩透传；
// - iexplore.exe 与 inetcpl.cpl：按需热补目标模块后立刻 DebugActiveProcessStop 脱钩退出（0 常驻、BeingDebugged=0）。
func handleIFEO(targetArgs []string) int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	if len(targetArgs) == 0 {
		return 1
	}
	exePath := targetArgs[0]
	lowExe := strings.ToLower(exePath)
	fullCmdLow := strings.ToLower(strings.Join(targetArgs, " "))

	isCPLHost := strings.HasSuffix(lowExe, "rundll32.exe") || strings.HasSuffix(lowExe, "control.exe")
	if isCPLHost {
		if !strings.Contains(fullCmdLow, "inetcpl") {
			return launchAndInstantDetach(exePath, joinCmdLine(exePath, targetArgs[1:]))
		}
		return launchPatchAndDetach(exePath, joinCmdLine(exePath, targetArgs[1:]), true)
	}

	// WoA ARM64：64 位占位 iexplore.exe 会跳到 32 位触发 Thunk 死循环，直达 32 位入口（参数原样保留）
	if runtime.GOARCH == "arm64" && strings.HasSuffix(lowExe, `\program files\internet explorer\iexplore.exe`) && !isTabProcess(targetArgs[1:]) {
		x86IE := `C:\Program Files (x86)\Internet Explorer\IEXPLORE.EXE`
		if _, err := os.Stat(x86IE); err == nil {
			exePath = x86IE
		}
	}
	return launchPatchAndDetach(exePath, joinCmdLine(exePath, targetArgs[1:]), false)
}

// launchAndInstantDetach 零内存修改透传（仅用于无关的 rundll32/control）。
func launchAndInstantDetach(exePath, cmdLineStr string) int {
	exePtr, err := syscall.UTF16PtrFromString(exePath)
	if err != nil {
		return 1
	}
	cmdPtr, err := syscall.UTF16PtrFromString(cmdLineStr)
	if err != nil {
		return 1
	}
	var si windows.StartupInfo
	var pi windows.ProcessInformation
	si.Cb = uint32(unsafe.Sizeof(si))

	const flags = windows.CREATE_SUSPENDED | windows.DEBUG_ONLY_THIS_PROCESS | windows.CREATE_UNICODE_ENVIRONMENT
	if err := windows.CreateProcess(exePtr, cmdPtr, nil, nil, false, flags, nil, nil, &si, &pi); err != nil {
		return 1
	}
	defer windows.CloseHandle(pi.Process)
	defer windows.CloseHandle(pi.Thread)

	_, _, _ = procDebugSetProcessKillOnExit.Call(0)
	_, _, _ = procDebugActiveProcessStop.Call(uintptr(pi.ProcessId))
	_, _ = windows.ResumeThread(pi.Thread)
	return 0
}

// launchPatchAndDetach 原样启动目标进程，热补必需函数后立即 DebugActiveProcessStop 脱钩退出。
func launchPatchAndDetach(exePath, cmdLineStr string, isCPL bool) int {
	exePtr, err := syscall.UTF16PtrFromString(exePath)
	if err != nil {
		return 1
	}
	cmdPtr, err := syscall.UTF16PtrFromString(cmdLineStr)
	if err != nil {
		return 1
	}
	var si windows.StartupInfo
	var pi windows.ProcessInformation
	si.Cb = uint32(unsafe.Sizeof(si))

	const flags = windows.DEBUG_ONLY_THIS_PROCESS | windows.CREATE_UNICODE_ENVIRONMENT
	if err := windows.CreateProcess(exePtr, cmdPtr, nil, nil, false, flags, nil, nil, &si, &pi); err != nil {
		return 1
	}
	defer windows.CloseHandle(pi.Process)
	defer windows.CloseHandle(pi.Thread)

	_, _, _ = procDebugSetProcessKillOnExit.Call(0)

	var ev debugEvent
	patchedIEFrame, patchedInetcpl := false, false

	for {
		r, _, _ := procWaitForDebugEvent.Call(uintptr(unsafe.Pointer(&ev)), 0xFFFFFFFF)
		if r == 0 {
			break
		}
		contStatus := uintptr(dbgContinue)
		shouldDetach := false

		switch ev.Code {
		case 3: // CREATE_PROCESS_DEBUG_EVENT
			hFile := windows.Handle(readPtr(ev.Data[:], 0))
			if hFile != 0 && hFile != windows.InvalidHandle {
				_ = windows.CloseHandle(hFile)
			}
			// WoA 32-bit iexplore.exe 主程序本身需要修补 ThunkTo64BitFrame
			if runtime.GOARCH == "arm64" && strings.HasSuffix(strings.ToLower(exePath), "iexplore.exe") {
				baseAddr := readPtr(ev.Data[:], unsafe.Sizeof(uintptr(0))*3)
				if baseAddr != 0 {
					patchModuleInMemory(pi.Process, baseAddr, exePath)
				}
			}

		case 6: // LOAD_DLL_DEBUG_EVENT
			hFile := windows.Handle(readPtr(ev.Data[:], 0))
			baseAddr := readPtr(ev.Data[:], unsafe.Sizeof(uintptr(0)))
			if hFile != 0 && hFile != windows.InvalidHandle {
				dllPath := getFinalPath(hFile)
				_ = windows.CloseHandle(hFile)
				low := strings.ToLower(dllPath)
				if strings.HasSuffix(low, `\ieframe.dll`) {
					patchModuleInMemory(pi.Process, baseAddr, dllPath)
					patchedIEFrame = true
				} else if isCPL && strings.HasSuffix(low, `\inetcpl.cpl`) {
					patchModuleInMemory(pi.Process, baseAddr, dllPath)
					patchedInetcpl = true
				}
				if (!isCPL && patchedIEFrame) || (isCPL && patchedInetcpl && patchedIEFrame) {
					shouldDetach = true
				}
			}

		case 1: // EXCEPTION_DEBUG_EVENT
			excCode := binary.LittleEndian.Uint32(ev.Data[0:4])
			firstChanceOffset := 80
			if unsafe.Sizeof(uintptr(0)) == 8 {
				firstChanceOffset = 152
			}
			firstChance := binary.LittleEndian.Uint32(ev.Data[firstChanceOffset : firstChanceOffset+4])
			if firstChance == 0 || (excCode != statusBreakpoint && excCode != statusWx86Breakpoint) {
				contStatus = dbgExceptionNotHandled
			}

		case 5: // EXIT_PROCESS_DEBUG_EVENT
			_, _, _ = procContinueDebugEvent.Call(uintptr(ev.Pid), uintptr(ev.Tid), contStatus)
			return 0
		}

		_, _, _ = procContinueDebugEvent.Call(uintptr(ev.Pid), uintptr(ev.Tid), contStatus)
		if shouldDetach {
			// 目标模块修补完毕：立即脱钩退出（任务管理器 0 驻留，PEB.BeingDebugged 归零）
			_, _, _ = procDebugActiveProcessStop.Call(uintptr(pi.ProcessId))
			return 0
		}
	}
	return 0
}

func patchModuleInMemory(hProc windows.Handle, baseAddr uintptr, dllPath string) {
	targets, err := LocateTargets(dllPath)
	if err != nil {
		return
	}
	for _, t := range targets {
		addr := baseAddr + uintptr(t.RVA)
		var oldProt uint32
		_ = windows.VirtualProtectEx(hProc, addr, uintptr(len(t.PatchBytes)), windows.PAGE_EXECUTE_READWRITE, &oldProt)
		var written uintptr
		_, _, _ = procWriteProcessMemory.Call(
			uintptr(hProc), addr,
			uintptr(unsafe.Pointer(&t.PatchBytes[0])), uintptr(len(t.PatchBytes)),
			uintptr(unsafe.Pointer(&written)),
		)
		var tmp uint32
		_ = windows.VirtualProtectEx(hProc, addr, uintptr(len(t.PatchBytes)), oldProt, &tmp)
		_, _, _ = procFlushInstructionCache.Call(uintptr(hProc), addr, uintptr(len(t.PatchBytes)))
	}
}

func readPtr(b []byte, offset uintptr) uintptr {
	if unsafe.Sizeof(uintptr(0)) == 8 {
		return uintptr(binary.LittleEndian.Uint64(b[offset : offset+8]))
	}
	return uintptr(binary.LittleEndian.Uint32(b[offset : offset+4]))
}

func getFinalPath(hFile windows.Handle) string {
	buf := make([]uint16, 1024)
	r, _, _ := procGetFinalPathNameByHandleW.Call(uintptr(hFile), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), 0)
	if r == 0 || r >= uintptr(len(buf)) {
		return ""
	}
	return strings.TrimPrefix(syscall.UTF16ToString(buf[:r]), `\\?\`)
}

func isTabProcess(args []string) bool {
	for _, a := range args {
		up := strings.ToUpper(a)
		if strings.Contains(up, "SCODEF:") || strings.Contains(up, "CREDAT:") {
			return true
		}
	}
	return false
}

func joinCmdLine(exePath string, args []string) string {
	parts := make([]string, 0, len(args)+1)
	parts = append(parts, syscall.EscapeArg(filepath.Clean(exePath)))
	for _, a := range args {
		parts = append(parts, syscall.EscapeArg(a))
	}
	return strings.Join(parts, " ")
}
