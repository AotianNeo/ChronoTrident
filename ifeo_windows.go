//go:build windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	DEBUG_PROCESS              = 0x00000001
	DEBUG_ONLY_THIS_PROCESS    = 0x00000002
	CREATE_UNICODE_ENVIRONMENT = 0x00000400
	CREATE_NO_WINDOW           = 0x08000000
	DBG_CONTINUE               = 0x00010002
	DBG_EXCEPTION_NOT_HANDLED  = 0x80010001
	EXCEPTION_DEBUG_EVENT      = 1
	CREATE_THREAD_DEBUG_EVENT  = 2
	CREATE_PROCESS_DEBUG_EVENT = 3
	EXIT_THREAD_DEBUG_EVENT    = 4
	EXIT_PROCESS_DEBUG_EVENT   = 5
	LOAD_DLL_DEBUG_EVENT       = 6
	UNLOAD_DLL_DEBUG_EVENT     = 7
	OUTPUT_DEBUG_STRING_EVENT  = 8
	RIP_EVENT                  = 9
	PROCESS_VM_WRITE           = 0x0020
	PROCESS_VM_OPERATION       = 0x0008
	PROCESS_VM_READ            = 0x0010
	PROCESS_QUERY_INFORMATION  = 0x0400
)

type DEBUG_EVENT struct {
	DebugEventCode uint32
	ProcessId      uint32
	ThreadId       uint32
	_              uint32 // padding to align Union on 64-bit
	Union          [160]byte
}

type LOAD_DLL_DEBUG_INFO struct {
	File                windows.Handle
	BaseOfDll           uintptr
	DebugInfoFileOffset uint32
	DebugInfoSize       uint32
	ImageName           uintptr
	Unicode             uint16
}

type CREATE_PROCESS_DEBUG_INFO struct {
	File                windows.Handle
	Process             windows.Handle
	Thread              windows.Handle
	BaseOfImage         uintptr
	DebugInfoFileOffset uint32
	DebugInfoSize       uint32
	ThreadLocalBase     uintptr
	StartAddress        uintptr
	ImageName           uintptr
	Unicode             uint16
}

type EXCEPTION_RECORD64 struct {
	ExceptionCode        uint32
	ExceptionFlags       uint32
	ExceptionRecord      uint64
	ExceptionAddress     uint64
	NumberParameters     uint32
	_                    uint32
	ExceptionInformation [15]uint64
}

type EXCEPTION_DEBUG_INFO64 struct {
	ExceptionRecord EXCEPTION_RECORD64
	FirstChance     uint32
}

type rtlOSVersionInfoExW struct {
	dwOSVersionInfoSize uint32
	dwMajorVersion      uint32
	dwMinorVersion      uint32
	dwBuildNumber       uint32
	dwPlatformId        uint32
	szCSDVersion        [128]uint16
	wServicePackMajor   uint16
	wServicePackMinor   uint16
	wSuiteMask          uint16
	wProductType        byte
	wReserved           byte
}

var (
	modkernel32                   = windows.NewLazySystemDLL("kernel32.dll")
	modntdll                      = windows.NewLazySystemDLL("ntdll.dll")
	modshell32                    = windows.NewLazySystemDLL("shell32.dll")
	procWaitForDebugEvent         = modkernel32.NewProc("WaitForDebugEvent")
	procContinueDebugEvent        = modkernel32.NewProc("ContinueDebugEvent")
	procDebugActiveProcessStop    = modkernel32.NewProc("DebugActiveProcessStop")
	procDebugSetProcessKillOnExit = modkernel32.NewProc("DebugSetProcessKillOnExit")
	procWriteProcessMemory        = modkernel32.NewProc("WriteProcessMemory")
	procReadProcessMemory         = modkernel32.NewProc("ReadProcessMemory")
	procWow64GetThreadContext     = modkernel32.NewProc("Wow64GetThreadContext")
	procGetThreadContext          = modkernel32.NewProc("GetThreadContext")
	procOpenThread                = modkernel32.NewProc("OpenThread")
	procFlushInstructionCache     = modkernel32.NewProc("FlushInstructionCache")
	procGetFinalPathNameByHandleW = modkernel32.NewProc("GetFinalPathNameByHandleW")
	procAttachConsole             = modkernel32.NewProc("AttachConsole")
	procRtlGetVersion             = modntdll.NewProc("RtlGetVersion")
	procShellExecuteW             = modshell32.NewProc("ShellExecuteW")
)

const (
	installDirPath      = `C:\ProgramData\ChronoTrident`
	installedExe        = `C:\ProgramData\ChronoTrident\chronotrident.exe`
	edgeBHOCLSID        = `{1FD49718-1D00-4B19-AF5F-070AF6D5D54C}`
	edgeFCKExceptionKey = `SOFTWARE\Microsoft\Internet Explorer\Main\FeatureControl\FEATURE_BYPASS_SBE_D14030E5D684`
)

// edgeFCKExceptionKeys are the 4 undocumented 64-bit HKLM FeatureControl keys checked by
// both Edge's Installer\setup.exe (Microsoft.Setup.Install.IEFCKExceptionSet) and
// ie_to_edge_bho.dll / ie_to_edge_stub.exe. At least one key must exist in 64-bit HKLM
// for RedirectSitesFromInternetExplorerPreventBHOInstall=1 and RedirectMode=0 to take
// effect on Win10 20H2~22H2 and Windows 11.
var edgeFCKExceptionKeys = []string{
	`SOFTWARE\Microsoft\Internet Explorer\Main\FeatureControl\FEATURE_BYPASS_SBE_D14030E5D684`,
	`SOFTWARE\Microsoft\Internet Explorer\Main\FeatureControl\FEATURE_BYPASS_SBE_C024E5C43112`,
	`SOFTWARE\Microsoft\Internet Explorer\Main\FeatureControl\FEATURE_BYPASS_SBE_08A97D41B2F8`,
	`SOFTWARE\Microsoft\Internet Explorer\Main\FeatureControl\FEATURE_BYPASS_SBE_73CACB760290`,
}

func attachParentConsole() {
	r, _, _ := procAttachConsole.Call(uintptr(0xFFFFFFFF))
	if r != 0 {
		hOut, err := windows.GetStdHandle(windows.STD_OUTPUT_HANDLE)
		if err == nil && hOut != 0 && hOut != windows.InvalidHandle {
			os.Stdout = os.NewFile(uintptr(hOut), "/dev/stdout")
		}
		hErr, err := windows.GetStdHandle(windows.STD_ERROR_HANDLE)
		if err == nil && hErr != 0 && hErr != windows.InvalidHandle {
			os.Stderr = os.NewFile(uintptr(hErr), "/dev/stderr")
		}
	}
}

func getFilePathFromHandle(hFile windows.Handle) string {
	if hFile == 0 || hFile == windows.InvalidHandle {
		return ""
	}
	buf := make([]uint16, 1024)
	r, _, _ := procGetFinalPathNameByHandleW.Call(
		uintptr(hFile),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		0,
	)
	if r == 0 || r >= uintptr(len(buf)) {
		return ""
	}
	s := syscall.UTF16ToString(buf[:r])
	return strings.TrimPrefix(s, `\\?\`)
}

func appendLog(format string, args ...any) {
	_ = os.MkdirAll(installDirPath, 0755)
	f, err := os.OpenFile(filepath.Join(installDirPath, `ifeo.log`), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, format+"\r\n", args...)
}

func patchLoadedModuleInMemory(hProcess windows.Handle, baseAddr uintptr, dllPath string) {
	targets, err := LocateTargets(dllPath)
	if err != nil {
		appendLog("[!] LocateTargets(%s) error: %v", dllPath, err)
		return
	}
	for _, t := range targets {
		destAddr := baseAddr + uintptr(t.RVA)
		var oldProt uint32
		err := windows.VirtualProtectEx(hProcess, destAddr, uintptr(len(t.PatchBytes)), windows.PAGE_EXECUTE_READWRITE, &oldProt)
		if err != nil {
			appendLog("[!] VirtualProtectEx(0x%x) error: %v", destAddr, err)
			continue
		}
		var written uintptr
		r1, _, e1 := procWriteProcessMemory.Call(
			uintptr(hProcess),
			destAddr,
			uintptr(unsafe.Pointer(&t.PatchBytes[0])),
			uintptr(len(t.PatchBytes)),
			uintptr(unsafe.Pointer(&written)),
		)
		procFlushInstructionCache.Call(uintptr(hProcess), destAddr, uintptr(len(t.PatchBytes)))
		var dummy uint32
		_ = windows.VirtualProtectEx(hProcess, destAddr, uintptr(len(t.PatchBytes)), oldProt, &dummy)
		appendLog("[+] Patched %s @ 0x%x (r1=%d, written=%d, err=%v)", t.Name, destAddr, r1, written, e1)
	}
}

// RunIFEOInterceptor launches the target process under a debug loop (bypassing IFEO recursion via DEBUG_ONLY_THIS_PROCESS),
// intercepts LOAD_DLL_DEBUG_EVENT for ieframe.dll and inetcpl.cpl, patches the SBE/Homepage functions in memory,
// and cleanly continues execution.
func RunIFEOInterceptor(targetArgs []string) int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if len(targetArgs) == 0 {
		return 1
	}
	exePath := targetArgs[0]
	if !strings.ContainsAny(exePath, `\/`) {
		if resolved, err := exec.LookPath(exePath); err == nil {
			exePath = resolved
		} else if sysDir, err := windows.GetSystemDirectory(); err == nil {
			exePath = filepath.Join(sysDir, exePath)
		}
	}
	appendLog("=== RunIFEOInterceptor exePath=%s args: %v ===", exePath, targetArgs)

	// Reconstruct full command line
	var cmdParts []string
	for _, arg := range targetArgs {
		cmdParts = append(cmdParts, syscall.EscapeArg(arg))
	}
	cmdLine, err := syscall.UTF16PtrFromString(strings.Join(cmdParts, " "))
	if err != nil {
		return 1
	}
	exePtr, err := syscall.UTF16PtrFromString(exePath)
	if err != nil {
		return 1
	}

	isTabCmd := false
	for _, a := range targetArgs[1:] {
		up := strings.ToUpper(a)
		if strings.Contains(up, "SCODEF:") || strings.Contains(up, "CREDAT:") {
			isTabCmd = true
			break
		}
	}

	// On Windows on ARM (WoA), 64-bit Program Files\Internet Explorer\iexplore.exe has no DesktopFrameProcess
	// and thunks to 32-bit Program Files (x86)\Internet Explorer\IEXPLORE.EXE. Under x86 WOW64 on ARM64,
	// GetNativeSystemInfo returns PROCESSOR_ARCHITECTURE_AMD64 (9) instead of ARM64 (12),
	// causing an infinite ping-pong loop unless redirected directly and patched.
	if runtime.GOARCH == "arm64" && strings.HasSuffix(strings.ToLower(exePath), `\program files\internet explorer\iexplore.exe`) {
		if !isTabCmd {
			x86IE := `C:\Program Files (x86)\Internet Explorer\IEXPLORE.EXE`
			if _, err := os.Stat(x86IE); err == nil {
				exePath = x86IE
				targetArgs[0] = x86IE
				cmdParts[0] = syscall.EscapeArg(x86IE)
				cmdLine, _ = syscall.UTF16PtrFromString(strings.Join(cmdParts, " "))
				exePtr, _ = syscall.UTF16PtrFromString(exePath)
				appendLog("[*] WoA Frame launch redirected directly to 32-bit %s", x86IE)
			}
		}
	}

	// If iexplore.exe does not exist at target path (e.g., removed by Win11 update),
	// load ieframe.dll!DesktopFrameProcess directly in-process.
	if _, statErr := os.Stat(exePath); os.IsNotExist(statErr) && strings.HasSuffix(strings.ToLower(exePath), "iexplore.exe") {
		return runDirectIEHost(targetArgs[1:])
	}

	var si windows.StartupInfo
	var pi windows.ProcessInformation
	si.Cb = uint32(unsafe.Sizeof(si))

	err = windows.CreateProcess(
		exePtr,
		cmdLine,
		nil,
		nil,
		false,
		DEBUG_ONLY_THIS_PROCESS|CREATE_UNICODE_ENVIRONMENT,
		nil,
		nil,
		&si,
		&pi,
	)
	if err != nil {
		appendLog("[!] CreateProcess failed: %v", err)
		return 1
	}
	defer windows.CloseHandle(pi.Process)
	defer windows.CloseHandle(pi.Thread)

	procDebugSetProcessKillOnExit.Call(0)

	isInetcplHost := strings.HasSuffix(strings.ToLower(exePath), "rundll32.exe") || strings.HasSuffix(strings.ToLower(exePath), "control.exe")

	procHandles := map[uint32]windows.Handle{
		pi.ProcessId: pi.Process,
	}

	var ev DEBUG_EVENT
	for {
		ret, _, eWait := procWaitForDebugEvent.Call(uintptr(unsafe.Pointer(&ev)), 0xFFFFFFFF)
		if ret == 0 {
			appendLog("  [!] WaitForDebugEvent returned 0 (err=%v)", eWait)
			break
		}

		continueStatus := uint32(DBG_CONTINUE)

		switch ev.DebugEventCode {
		case CREATE_PROCESS_DEBUG_EVENT:
			info := (*CREATE_PROCESS_DEBUG_INFO)(unsafe.Pointer(&ev.Union[0]))
			if info.Process != 0 && ev.ProcessId != pi.ProcessId {
				procHandles[ev.ProcessId] = info.Process
			}
			exeImgPath := getFilePathFromHandle(info.File)
			if info.File != 0 {
				windows.CloseHandle(info.File)
			}
			if strings.HasSuffix(strings.ToLower(exeImgPath), `\iexplore.exe`) && !isTabCmd {
				hProc := procHandles[ev.ProcessId]
				if hProc == 0 {
					hProc = pi.Process
				}
				patchLoadedModuleInMemory(hProc, info.BaseOfImage, exeImgPath)
			}

		case LOAD_DLL_DEBUG_EVENT:
			info := (*LOAD_DLL_DEBUG_INFO)(unsafe.Pointer(&ev.Union[0]))
			dllPath := getFilePathFromHandle(info.File)
			if info.File != 0 {
				windows.CloseHandle(info.File)
			}
			lowPath := strings.ToLower(dllPath)
			if strings.HasSuffix(lowPath, `\ieframe.dll`) || strings.HasSuffix(lowPath, `\inetcpl.cpl`) {
				hProc := procHandles[ev.ProcessId]
				if hProc == 0 {
					hProc = pi.Process
				}
				patchLoadedModuleInMemory(hProc, info.BaseOfDll, dllPath)
				procContinueDebugEvent.Call(uintptr(ev.ProcessId), uintptr(ev.ThreadId), uintptr(DBG_CONTINUE))
				continue
			} else if !isInetcplHost {
				appendLog("  [DLL] %s @ 0x%x", dllPath, info.BaseOfDll)
			}

		case EXCEPTION_DEBUG_EVENT:
			ex := (*EXCEPTION_DEBUG_INFO64)(unsafe.Pointer(&ev.Union[0]))
			if ex.ExceptionRecord.ExceptionCode != 0x80000003 && ex.ExceptionRecord.ExceptionCode != 0x4000001F {
				appendLog("  [!] Exception PID=%d TID=%d Code=0x%08x Addr=0x%x FirstChance=%d", ev.ProcessId, ev.ThreadId, ex.ExceptionRecord.ExceptionCode, ex.ExceptionRecord.ExceptionAddress, ex.FirstChance)
				continueStatus = uint32(DBG_EXCEPTION_NOT_HANDLED)
			}

		case EXIT_PROCESS_DEBUG_EVENT:
			exitCode := *(*uint32)(unsafe.Pointer(&ev.Union[0]))
			appendLog("  [*] EXIT_PROCESS PID=%d ExitCode=0x%x (%d)", ev.ProcessId, exitCode, exitCode)
			if h, ok := procHandles[ev.ProcessId]; ok && ev.ProcessId != pi.ProcessId && h != 0 {
				windows.CloseHandle(h)
			}
			delete(procHandles, ev.ProcessId)
			procContinueDebugEvent.Call(uintptr(ev.ProcessId), uintptr(ev.ThreadId), uintptr(DBG_CONTINUE))
			if len(procHandles) == 0 {
				appendLog("  [*] Process PID %d exited normally before detach.", pi.ProcessId)
				return 0
			}
			continue
		}

		procContinueDebugEvent.Call(uintptr(ev.ProcessId), uintptr(ev.ThreadId), uintptr(continueStatus))
	}
	return 0
}

func runDirectIEHost(args []string) int {
	sysDir, err := windows.GetSystemDirectory()
	if err != nil {
		sysDir = `C:\Windows\System32`
	}
	ieframePath := filepath.Join(sysDir, "ieframe.dll")
	dll, err := windows.LoadLibrary(ieframePath)
	if err != nil {
		return 1
	}
	curProc, _ := windows.GetCurrentProcess()
	patchLoadedModuleInMemory(curProc, uintptr(dll), ieframePath)

	proc, err := windows.GetProcAddress(dll, "DesktopFrameProcess")
	if err != nil {
		return 1
	}
	ret, _, _ := syscall.SyscallN(proc)
	return int(ret)
}

// IsElevated reports whether the current process holds Administrator privileges.
func IsElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

// RelaunchElevated launches a new instance of the current executable with UAC elevation.
func RelaunchElevated(argLine string) error {
	selfPath, err := os.Executable()
	if err != nil {
		return err
	}
	verb, _ := syscall.UTF16PtrFromString("runas")
	file, _ := syscall.UTF16PtrFromString(selfPath)
	params, _ := syscall.UTF16PtrFromString(argLine)
	r, _, callErr := procShellExecuteW.Call(
		0,
		uintptr(unsafe.Pointer(verb)),
		uintptr(unsafe.Pointer(file)),
		uintptr(unsafe.Pointer(params)),
		0,
		1, // SW_SHOWNORMAL
	)
	if r <= 32 {
		if callErr != nil && callErr != syscall.Errno(0) {
			return callErr
		}
		return fmt.Errorf("ShellExecuteW(runas) returned code %d", r)
	}
	return nil
}

// OpenURL launches a URL or file with the default Windows handler.
func OpenURL(target string) {
	verb, _ := syscall.UTF16PtrFromString("open")
	urlPtr, _ := syscall.UTF16PtrFromString(target)
	procShellExecuteW.Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(urlPtr)), 0, 0, 1)
}

// LaunchInternetExplorer starts Internet Explorer directly via ShellExecuteW.
func LaunchInternetExplorer() error {
	iePath := `C:\Program Files\Internet Explorer\iexplore.exe`
	if _, err := os.Stat(iePath); err != nil {
		iePath = `C:\Program Files (x86)\Internet Explorer\iexplore.exe`
	}
	verb, _ := syscall.UTF16PtrFromString("open")
	exePtr, _ := syscall.UTF16PtrFromString(iePath)
	r, _, err := procShellExecuteW.Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(exePtr)), 0, 0, 1)
	if r <= 32 {
		return fmt.Errorf("failed to start %s (code=%d, err=%v)", iePath, r, err)
	}
	return nil
}

// LaunchInternetOptions opens the classic Internet Properties (inetcpl.cpl) dialog.
func LaunchInternetOptions() error {
	verb, _ := syscall.UTF16PtrFromString("open")
	exePtr, _ := syscall.UTF16PtrFromString("rundll32.exe")
	argPtr, _ := syscall.UTF16PtrFromString("shell32.dll,Control_RunDLL inetcpl.cpl,,0")
	r, _, err := procShellExecuteW.Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(exePtr)), uintptr(unsafe.Pointer(argPtr)), 0, 1)
	if r <= 32 {
		return fmt.Errorf("failed to open inetcpl.cpl (code=%d, err=%v)", r, err)
	}
	return nil
}

func publicDesktopShortcutPath() string {
	pubDesktop := os.Getenv("PUBLIC")
	if pubDesktop == "" {
		pubDesktop = `C:\Users\Public`
	}
	return filepath.Join(pubDesktop, "Desktop", "Internet Explorer.lnk")
}

var (
	nativeFCKOnce      sync.Once
	nativeFCKSupported bool
)

// detectNativeWin10FCKSupport inspects Windows build, architecture, and the live
// System32 iertutil.dll / ieframe.dll binaries to determine if Windows 10's built-in
// FEATURE_BYPASS_SBE_FDD5E421 (or pre-deprecation LTSC) allows zero-hook resurrection.
func detectNativeWin10FCKSupport(osBuild uint32) bool {
	nativeFCKOnce.Do(func() {
		// Windows 11 (22000+) stripped FEATURE_BYPASS_SBE_FDD5E421 from ieframe.dll/inetcpl.cpl.
		// Windows on ARM (arm64) uses IFEO to neutralize the WOW64 ThunkTo64BitFrame ping-pong bug.
		if osBuild >= 22000 || runtime.GOARCH == "arm64" {
			nativeFCKSupported = false
			return
		}
		winDir := os.Getenv("WINDIR")
		if winDir == "" {
			winDir = `C:\Windows`
		}
		iertPath := filepath.Join(winDir, `System32\iertutil.dll`)
		ieframePath := filepath.Join(winDir, `System32\ieframe.dll`)

		iertRaw, err1 := os.ReadFile(iertPath)
		ieframeRaw, err2 := os.ReadFile(ieframePath)
		if err1 == nil && err2 == nil {
			if binaryHasBypassSBEFCK(iertRaw, true) && binaryHasBypassSBEFCK(ieframeRaw, false) {
				nativeFCKSupported = true
				return
			}
			// Pre-deprecation Win10 builds (e.g. LTSC 2019 / early 19041) have neither
			// SBEUtil::InitOnceIsSBEEnabled nor FCK; no IFEO debugger is required there either.
			if targets, err := LocateTargets(ieframePath); err == nil {
				hasSBE := false
				for _, t := range targets {
					if strings.Contains(t.Name, "InitOnceIsSBEEnabled") || strings.Contains(t.Name, "InitOnceIsStandaloneIEDisabled") {
						hasSBE = true
						break
					}
				}
				if !hasSBE {
					nativeFCKSupported = true
					return
				}
			}
		}
		nativeFCKSupported = false
	})
	return nativeFCKSupported
}

// QuerySystemStatus probes OS version, elevation, Win10 FCK capability, IFEO hooks, Edge BHO, and IE options.
func QuerySystemStatus() SystemStatus {
	st := SystemStatus{
		IsAdmin: IsElevated(),
	}

	switch runtime.GOARCH {
	case "arm64":
		st.Arch = "ARM64 (Windows on ARM)"
	case "amd64":
		st.Arch = "AMD64 (x86_64)"
	default:
		st.Arch = strings.ToUpper(runtime.GOARCH)
	}

	// Accurate Windows version via RtlGetVersion + registry DisplayVersion / UBR
	var vi rtlOSVersionInfoExW
	vi.dwOSVersionInfoSize = uint32(unsafe.Sizeof(vi))
	procRtlGetVersion.Call(uintptr(unsafe.Pointer(&vi)))
	st.OSBuild = vi.dwBuildNumber

	osLabel := fmt.Sprintf("Windows %d.%d", vi.dwMajorVersion, vi.dwMinorVersion)
	if vi.dwMajorVersion == 10 {
		if vi.dwBuildNumber >= 22000 {
			osLabel = "Windows 11"
		} else {
			osLabel = "Windows 10"
		}
	}
	displayVer := ""
	ubrStr := ""
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE); err == nil {
		if v, _, err := k.GetStringValue("DisplayVersion"); err == nil && v != "" {
			displayVer = v
		}
		if u, _, err := k.GetIntegerValue("UBR"); err == nil {
			ubrStr = fmt.Sprintf(".%d", u)
		}
		k.Close()
	}
	if displayVer != "" {
		st.OSName = fmt.Sprintf("%s %s (Build %d%s)", osLabel, displayVer, vi.dwBuildNumber, ubrStr)
	} else {
		st.OSName = fmt.Sprintf("%s (Build %d%s)", osLabel, vi.dwBuildNumber, ubrStr)
	}

	st.NativeFCKSupported = detectNativeWin10FCKSupport(st.OSBuild)
	if st.NativeFCKSupported {
		st.RecommendedMode = ModeNativeFCK
	} else {
		st.RecommendedMode = ModeIFEO
	}

	if _, err := os.Stat(installedExe); err == nil {
		st.InstalledBinaryExists = true
	}

	// IFEO iexplore.exe
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\iexplore.exe`, registry.QUERY_VALUE); err == nil {
		if dbg, _, err := k.GetStringValue("Debugger"); err == nil && strings.Contains(strings.ToLower(dbg), "chronotrident") {
			st.IEHookInstalled = true
			st.IEHookDebugger = dbg
		}
		k.Close()
	}

	// IFEO Control Panel (rundll32.exe & control.exe)
	cplCount := 0
	for _, t := range []string{"rundll32.exe", "control.exe"} {
		if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\`+t, registry.QUERY_VALUE); err == nil {
			if dbg, _, err := k.GetStringValue("Debugger"); err == nil && strings.Contains(strings.ToLower(dbg), "chronotrident") {
				cplCount++
			}
			k.Close()
		}
	}
	st.CPLHookInstalled = cplCount == 2

	// Edge BHO check
	for _, bhoKey := range []string{
		`SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects\` + edgeBHOCLSID,
		`SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects\` + edgeBHOCLSID,
	} {
		if k, err := registry.OpenKey(registry.LOCAL_MACHINE, bhoKey, registry.QUERY_VALUE); err == nil {
			st.EdgeBHOPresent = true
			k.Close()
			break
		}
	}

	// Edge Policy lockdown check: both Edge Group Policy values AND one of the 4 Edge FCK
	// exception keys in 64-bit HKLM must be present so setup.exe and ie_to_edge_bho.dll
	// actually enforce PreventBHOInstall=1 and RedirectMode=0 on Win10 20H2~22H2 & Win11.
	edgeFCKUnlocked := false
	for _, ek := range edgeFCKExceptionKeys {
		if k, err := registry.OpenKey(registry.LOCAL_MACHINE, ek, registry.QUERY_VALUE|registry.WOW64_64KEY); err == nil {
			edgeFCKUnlocked = true
			k.Close()
			break
		}
	}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Policies\Microsoft\Edge`, registry.QUERY_VALUE); err == nil {
		mode, _, err1 := k.GetIntegerValue("RedirectSitesFromInternetExplorerRedirectMode")
		prevent, _, err2 := k.GetIntegerValue("RedirectSitesFromInternetExplorerPreventBHOInstall")
		if err1 == nil && err2 == nil && mode == 0 && prevent == 1 && edgeFCKUnlocked {
			st.EdgePolicyLocked = true
		}
		k.Close()
	}

	// Win10 FCK check (verify both 64-bit and WOW6432Node views)
	fckOK := 0
	for _, fp := range []string{
		`SOFTWARE\Microsoft\Internet Explorer\Main\FeatureControl\FEATURE_BYPASS_SBE_FDD5E421`,
		`SOFTWARE\WOW6432Node\Microsoft\Internet Explorer\Main\FeatureControl\FEATURE_BYPASS_SBE_FDD5E421`,
	} {
		if k, err := registry.OpenKey(registry.LOCAL_MACHINE, fp, registry.QUERY_VALUE); err == nil {
			vStar, _, errS := k.GetIntegerValue("*")
			vIE, _, errI := k.GetIntegerValue("iexplore.exe")
			if (errS == nil && vStar == 1) || (errI == nil && vIE == 1) {
				fckOK++
			}
			k.Close()
		}
	}
	st.FCKEnabled = fckOK == 2

	// PROTECTEDMODE64 Advanced Option check
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Internet Explorer\AdvancedOptions\CRYPTO\PROTECTEDMODE64`, registry.QUERY_VALUE); err == nil {
		st.Adv64OptionPresent = true
		k.Close()
	}

	// Isolation64Bit check (Policy or HKCU)
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Policies\Microsoft\Internet Explorer\Main`, registry.QUERY_VALUE); err == nil {
		if v, _, err := k.GetIntegerValue("Isolation64Bit"); err == nil && v == 1 {
			st.Isolation64Enabled = true
		}
		k.Close()
	}
	if !st.Isolation64Enabled {
		if k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Internet Explorer\Main`, registry.QUERY_VALUE); err == nil {
			if v, _, err := k.GetIntegerValue("Isolation64Bit"); err == nil && v == 1 {
				st.Isolation64Enabled = true
			}
			k.Close()
		}
	}

	if _, err := os.Stat(publicDesktopShortcutPath()); err == nil {
		st.DesktopShortcutExists = true
	}

	return st
}

// InstallAuto selects the optimal strategy for the current OS:
// Win10 x64/x86 with FEATURE_BYPASS_SBE_FDD5E421 -> Native Registry-Only (zero IFEO hooks);
// Win11 / ARM64 / ESU builds without FCK -> Full IFEO Runtime Engine.
func InstallAuto(alsoHookControlPanel bool) error {
	return InstallWithOptions(InstallOptions{
		Mode:               ModeAuto,
		HookControlPanel:   alsoHookControlPanel,
		RestoreAdv64Option: true,
		EnableIsolation64:  false,
		CreateDesktopIcon:  true,
		Logger:             func(s string) { fmt.Println(s) },
	})
}

// InstallIFEO explicitly installs the IFEO Debugger engine (preserves --install-ifeo CLI semantics).
func InstallIFEO(alsoHookControlPanel bool) error {
	return InstallWithOptions(InstallOptions{
		Mode:               ModeIFEO,
		HookControlPanel:   alsoHookControlPanel,
		RestoreAdv64Option: true,
		EnableIsolation64:  false,
		CreateDesktopIcon:  true,
		Logger:             func(s string) { fmt.Println(s) },
	})
}

// InstallWithOptions installs ChronoTrident with fine-grained control and structured logging.
func InstallWithOptions(opts InstallOptions) error {
	logf := func(format string, args ...any) {
		msg := fmt.Sprintf(format, args...)
		if opts.Logger != nil {
			opts.Logger(msg)
		}
	}

	mode := opts.Mode
	if mode == "" || mode == ModeAuto {
		st := QuerySystemStatus()
		mode = st.RecommendedMode
	}

	if mode == ModeNativeFCK {
		logf("[*] Mode: Win10 Native Registry-Only (FEATURE_BYPASS_SBE_FDD5E421 — zero IFEO hooks, zero process overhead)")
		// Clean up any stale ChronoTrident IFEO hooks if switching from IFEO to Native Registry mode.
		for _, t := range []string{"iexplore.exe", "rundll32.exe", "control.exe"} {
			keyPath := `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\` + t
			if k, err := registry.OpenKey(registry.LOCAL_MACHINE, keyPath, registry.QUERY_VALUE|registry.SET_VALUE); err == nil {
				if dbg, _, err := k.GetStringValue("Debugger"); err == nil && strings.Contains(strings.ToLower(dbg), "chronotrident") {
					_ = k.DeleteValue("Debugger")
					logf("[-] Cleared previous IFEO Debugger on %s (not needed in Win10 Native FCK mode)", t)
				}
				k.Close()
			}
		}
	} else {
		logf("[*] Mode: IFEO Zero-Tamper Dynamic Runtime Interceptor")
		selfPath, err := os.Executable()
		if err != nil {
			return err
		}
		if err := os.MkdirAll(installDirPath, 0755); err != nil {
			return fmt.Errorf("mkdir %s: %w", installDirPath, err)
		}
		// Clean any stale backup from previous live upgrade
		_ = os.Remove(installedExe + ".old")

		if !strings.EqualFold(selfPath, installedExe) {
			raw, err := os.ReadFile(selfPath)
			if err != nil {
				return err
			}
			if err := os.WriteFile(installedExe, raw, 0755); err != nil {
				// If chronotrident.exe is currently in use (an active IE session),
				// Windows allows renaming a running executable before placing the new binary.
				backupPath := installedExe + ".old"
				_ = os.Remove(backupPath)
				if renErr := os.Rename(installedExe, backupPath); renErr != nil {
					return fmt.Errorf("copy to %s: %w", installedExe, err)
				}
				if writeErr := os.WriteFile(installedExe, raw, 0755); writeErr != nil {
					_ = os.Rename(backupPath, installedExe)
					return fmt.Errorf("write %s after rename: %w", installedExe, writeErr)
				}
				logf("[*] Upgraded active binary cleanly via atomic rename -> %s", installedExe)
			} else {
				logf("[+] Deployed binary -> %s", installedExe)
			}
		} else {
			logf("[*] Running directly from %s", installedExe)
		}

		debuggerVal := fmt.Sprintf(`"%s" --ifeo`, installedExe)

		// 1. Register IFEO for iexplore.exe (and optionally rundll32.exe & control.exe)
		targets := []string{"iexplore.exe"}
		if opts.HookControlPanel {
			targets = append(targets, "rundll32.exe", "control.exe")
		}

		for _, t := range targets {
			keyPath := `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\` + t
			k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, keyPath, registry.SET_VALUE)
			if err != nil {
				return fmt.Errorf("create IFEO key %s: %w", keyPath, err)
			}
			if err := k.SetStringValue("Debugger", debuggerVal); err != nil {
				k.Close()
				return err
			}
			k.Close()
			logf("[+] Registered IFEO Debugger for %-14s -> %s", t, debuggerVal)
		}

		// If user unchecked Control Panel hook during re-install, remove old CPL IFEO hooks cleanly.
		if !opts.HookControlPanel {
			for _, t := range []string{"rundll32.exe", "control.exe"} {
				keyPath := `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\` + t
				if k, err := registry.OpenKey(registry.LOCAL_MACHINE, keyPath, registry.QUERY_VALUE|registry.SET_VALUE); err == nil {
					if dbg, _, err := k.GetStringValue("Debugger"); err == nil && strings.Contains(strings.ToLower(dbg), "chronotrident") {
						_ = k.DeleteValue("Debugger")
						logf("[-] Cleared optional Control Panel IFEO hook on %s", t)
					}
					k.Close()
				}
			}
		}
	}

	// 2. Set FEATURE_BYPASS_SBE_FDD5E421 for Win10 SAC native bypass (64-bit & 32-bit WOW64)
	fckPaths := []string{
		`SOFTWARE\Microsoft\Internet Explorer\Main\FeatureControl\FEATURE_BYPASS_SBE_FDD5E421`,
		`SOFTWARE\WOW6432Node\Microsoft\Internet Explorer\Main\FeatureControl\FEATURE_BYPASS_SBE_FDD5E421`,
	}
	for _, fp := range fckPaths {
		k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, fp, registry.SET_VALUE)
		if err != nil {
			if mode == ModeNativeFCK {
				return fmt.Errorf("create FCK key %s: %w", fp, err)
			}
			continue
		}
		_ = k.SetDWordValue("*", 1)
		_ = k.SetDWordValue("iexplore.exe", 1)
		_ = k.SetDWordValue("rundll32.exe", 1)
		_ = k.SetDWordValue("control.exe", 1)
		k.Close()
	}
	logf("[+] Enabled HKLM FEATURE_BYPASS_SBE_FDD5E421 (64-bit & WOW6432Node: *, iexplore.exe, rundll32.exe, control.exe)")

	// 3. Ensure IconsVisible = 1 and ShowIconsCommand in both 64-bit and WOW6432Node
	for _, infoKey := range []string{
		`SOFTWARE\Clients\StartMenuInternet\IEXPLORE.EXE\InstallInfo`,
		`SOFTWARE\WOW6432Node\Clients\StartMenuInternet\IEXPLORE.EXE\InstallInfo`,
	} {
		if k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, infoKey, registry.SET_VALUE); err == nil {
			_ = k.SetDWordValue("IconsVisible", 1)
			_ = k.SetStringValue("ShowIconsCommand", `"C:\Program Files\Internet Explorer\iexplore.exe"`)
			k.Close()
		}
	}

	// 4. Clear Win11 IE disable policies & neutralize Edge BHO redirector
	if k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, `SOFTWARE\Policies\Microsoft\Internet Explorer\Main`, registry.SET_VALUE); err == nil {
		_ = k.DeleteValue("DisableInternetExplorerApp")
		_ = k.DeleteValue("DisableInternetExplorerLaunchViaCOM")
		_ = k.SetDWordValue("DisableFirstRunCustomize", 1)
		k.Close()
	}
	if k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, `SOFTWARE\Policies\Microsoft\Edge`, registry.SET_VALUE); err == nil {
		_ = k.SetDWordValue("RedirectSitesFromInternetExplorerRedirectMode", 0)
		_ = k.SetDWordValue("RedirectSitesFromInternetExplorerPreventBHOInstall", 1)
		k.Close()
	}
	// Unlock Edge setup.exe & ie_to_edge_bho.dll policy gate (64-bit HKLM key presence check).
	// Without one of these 4 keys, Edge setup.exe silently ignores PreventBHOInstall=1 on updates
	// and ie_to_edge_bho.dll ignores RedirectMode=0 on Win10 20H2~22H2 & Win11.
	if k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, edgeFCKExceptionKey, registry.SET_VALUE|registry.WOW64_64KEY); err == nil {
		k.Close()
		logf("[+] Unlocked Edge BHO & Installer policy gate (%s)", edgeFCKExceptionKey)
	}
	for _, bhoKey := range []string{
		`SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects\` + edgeBHOCLSID,
		`SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects\` + edgeBHOCLSID,
	} {
		_ = registry.DeleteKey(registry.LOCAL_MACHINE, bhoKey)
	}
	for _, mainKey := range []string{
		`SOFTWARE\Microsoft\Internet Explorer\Main`,
		`SOFTWARE\WOW6432Node\Microsoft\Internet Explorer\Main`,
	} {
		if k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, mainKey, registry.SET_VALUE); err == nil {
			_ = k.SetDWordValue("NoBrowserBars", 1)
			_ = k.SetDWordValue("DisableFirstRunCustomize", 1)
			k.Close()
		}
	}
	logf("[+] Neutralized Edge redirect BHO & applied anti-redirection policies")

	// 5. Expose "Enable 64-bit processes for Enhanced Protected Mode*" (inetcpl.cpl,-4755)
	if opts.RestoreAdv64Option {
		adv64Path := `SOFTWARE\Microsoft\Internet Explorer\AdvancedOptions\CRYPTO\PROTECTEDMODE64`
		if k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, adv64Path, registry.SET_VALUE); err == nil {
			_ = k.SetStringValue("Text", "Enable 64-bit processes for Enhanced Protected Mode*")
			_ = k.SetStringValue("PlugUIText", "@C:\\Windows\\System32\\inetcpl.cpl,-4755")
			_ = k.SetStringValue("RegPath", "SOFTWARE\\Microsoft\\Internet Explorer\\Main")
			_ = k.SetStringValue("RegPoliciesPath", "SOFTWARE\\Policies\\Microsoft\\Internet Explorer\\Main")
			_ = k.SetStringValue("ValueName", "Isolation64Bit")
			_ = k.SetStringValue("Type", "checkbox")
			_ = k.SetDWordValue("CheckedValue", 1)
			_ = k.SetDWordValue("UncheckedValue", 0)
			_ = k.SetDWordValue("DefaultValue", 0)
			_ = k.SetDWordValue("HKeyRoot", 0x80000001) // HKEY_CURRENT_USER
			_ = k.SetDWordValue("IEOnly", 1)
			k.Close()
			logf("[+] Restored PROTECTEDMODE64 checkbox in Internet Options (inetcpl.cpl,-4755)")
		}
	}

	// 6. Optional 64-bit EPM Tab Process toggle
	if k, _, err := registry.CreateKey(registry.CURRENT_USER, `Software\Microsoft\Internet Explorer\Main`, registry.SET_VALUE); err == nil {
		if opts.EnableIsolation64 {
			_ = k.SetDWordValue("Isolation64Bit", 1)
			logf("[+] Enabled 64-bit tab processes for Enhanced Protected Mode (Isolation64Bit = 1)")
		} else {
			_ = k.SetDWordValue("Isolation64Bit", 0)
		}
		k.Close()
	}

	// 7. Create Desktop shortcut on Public Desktop silently (CREATE_NO_WINDOW)
	if opts.CreateDesktopIcon {
		lnkPath := publicDesktopShortcutPath()
		psCmd := fmt.Sprintf(`$s=(New-Object -ComObject WScript.Shell).CreateShortcut('%s'); $s.TargetPath='C:\Program Files\Internet Explorer\iexplore.exe'; $s.IconLocation='C:\Program Files\Internet Explorer\iexplore.exe,0'; $s.Description='Internet Explorer'; $s.Save()`, lnkPath)
		cmd := exec.Command("powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", psCmd)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: CREATE_NO_WINDOW}
		if err := cmd.Run(); err == nil {
			logf("[+] Created Public Desktop shortcut -> %s", lnkPath)
		}
	}

	return nil
}

// UninstallIFEO preserves CLI compatibility.
func UninstallIFEO() error {
	return UninstallWithOptions(UninstallOptions{
		RemoveDesktopIcon: true,
		RemoveInstalled:   true,
		Logger:            func(s string) { fmt.Println(s) },
	})
}

// UninstallWithOptions cleanly removes ChronoTrident IFEO hooks and optional artifacts.
func UninstallWithOptions(opts UninstallOptions) error {
	logf := func(format string, args ...any) {
		msg := fmt.Sprintf(format, args...)
		if opts.Logger != nil {
			opts.Logger(msg)
		}
	}

	for _, t := range []string{"iexplore.exe", "rundll32.exe", "control.exe"} {
		keyPath := `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\` + t
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, keyPath, registry.QUERY_VALUE|registry.SET_VALUE)
		if err != nil {
			continue
		}
		if dbg, _, err := k.GetStringValue("Debugger"); err == nil && strings.Contains(strings.ToLower(dbg), "chronotrident") {
			if delErr := k.DeleteValue("Debugger"); delErr != nil {
				k.Close()
				return fmt.Errorf("delete Debugger on %s: %w", t, delErr)
			}
			logf("[-] Removed IFEO Debugger from %s", t)
		}
		k.Close()
	}

	// Remove Win10 FEATURE_BYPASS_SBE_FDD5E421 keys & Edge FCK exception key
	for _, fp := range []string{
		`SOFTWARE\Microsoft\Internet Explorer\Main\FeatureControl\FEATURE_BYPASS_SBE_FDD5E421`,
		`SOFTWARE\WOW6432Node\Microsoft\Internet Explorer\Main\FeatureControl\FEATURE_BYPASS_SBE_FDD5E421`,
		edgeFCKExceptionKey,
	} {
		if err := registry.DeleteKey(registry.LOCAL_MACHINE, fp); err == nil {
			logf("[-] Removed %s", fp)
		}
	}

	if opts.RemoveDesktopIcon {
		lnk := publicDesktopShortcutPath()
		if err := os.Remove(lnk); err == nil {
			logf("[-] Removed Desktop shortcut %s", lnk)
		}
	}

	if opts.RemoveInstalled {
		selfPath, _ := os.Executable()
		_ = os.Remove(installedExe + ".old")
		if !strings.EqualFold(selfPath, installedExe) {
			if err := os.Remove(installedExe); err == nil {
				logf("[-] Removed installed binary %s", installedExe)
			}
		}
	}

	return nil
}

// RunSystemDiagnostics concurrently scans all present system IE PE binaries for ChronoTrident signatures.
func RunSystemDiagnostics(logFn func(string)) (int, int) {
	winDir := os.Getenv("WINDIR")
	if winDir == "" {
		winDir = `C:\Windows`
	}
	candidates := []string{
		filepath.Join(winDir, `System32\ieframe.dll`),
		filepath.Join(winDir, `SysWOW64\ieframe.dll`),
		filepath.Join(winDir, `System32\inetcpl.cpl`),
		filepath.Join(winDir, `SysWOW64\inetcpl.cpl`),
	}
	if runtime.GOARCH == "arm64" {
		candidates = append(candidates, `C:\Program Files (x86)\Internet Explorer\iexplore.exe`)
	}

	type scanOutcome struct {
		path    string
		exists  bool
		targets []PatchTarget
		err     error
	}

	results := make([]scanOutcome, len(candidates))
	var wg sync.WaitGroup
	for i, p := range candidates {
		wg.Add(1)
		go func(idx int, path string) {
			defer wg.Done()
			if _, err := os.Stat(path); err != nil {
				results[idx] = scanOutcome{path: path, exists: false}
				return
			}
			targets, err := LocateTargets(path)
			results[idx] = scanOutcome{path: path, exists: true, targets: targets, err: err}
		}(i, p)
	}
	wg.Wait()

	scannedFiles := 0
	totalTargets := 0
	for _, r := range results {
		if !r.exists {
			continue
		}
		scannedFiles++
		if r.err != nil {
			logFn(fmt.Sprintf("[!] %s -> %v", r.path, r.err))
			continue
		}
		logFn(fmt.Sprintf("[*] %s (%d targets)", r.path, len(r.targets)))
		for _, t := range r.targets {
			totalTargets++
			logFn(fmt.Sprintf("    + %-38s [%s] RVA=0x%06X", t.Name, t.Arch, t.RVA))
		}
	}
	return scannedFiles, totalTargets
}
