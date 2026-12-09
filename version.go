package main

// Build metadata injected via -ldflags in GitHub Actions or local builds.
var (
	Version   = "v1.2.0"
	Commit    = "local"
	BuildDate = "unknown"
)

// DeployMode defines how ChronoTrident neutralizes IE deprecation on the target OS.
type DeployMode string

const (
	// ModeAuto automatically selects ModeNativeFCK on supported Win10 x64/x86 systems
	// (zero IFEO hooks, zero background process) and ModeIFEO on Win11 / ARM64 / ESU builds
	// where FEATURE_BYPASS_SBE_FDD5E421 has been stripped.
	ModeAuto DeployMode = "auto"
	// ModeNativeFCK uses Windows 10's built-in FEATURE_BYPASS_SBE_FDD5E421 + Edge BHO neutralization
	// without deploying chronotrident.exe or registering any IFEO Debugger keys.
	ModeNativeFCK DeployMode = "native-fck"
	// ModeIFEO deploys chronotrident.exe to C:\ProgramData\ChronoTrident and attaches IFEO Debugger hooks.
	ModeIFEO DeployMode = "ifeo"
)

// InstallOptions controls what InstallWithOptions configures on the system.
type InstallOptions struct {
	Mode               DeployMode
	HookControlPanel   bool
	RestoreAdv64Option bool
	EnableIsolation64  bool
	CreateDesktopIcon  bool
	Logger             func(string)
}

// UninstallOptions controls what UninstallWithOptions removes.
type UninstallOptions struct {
	RemoveDesktopIcon bool
	RemoveInstalled   bool
	Logger            func(string)
}

// GUIOptions configures startup behavior of the native Win32 GUI installer.
type GUIOptions struct {
	AutoAction   string // "", "install", "uninstall"
	InstallOpts  InstallOptions
	UninstallOpt UninstallOptions
}

// SystemStatus captures live ChronoTrident deployment and Windows environment telemetry.
type SystemStatus struct {
	OSName                string
	OSBuild               uint32
	Arch                  string
	IsAdmin               bool
	NativeFCKSupported    bool // True on Win10 non-ARM64 where FEATURE_BYPASS_SBE_FDD5E421 is verified in system binaries
	RecommendedMode       DeployMode
	IEHookInstalled       bool
	IEHookDebugger        string
	CPLHookInstalled      bool
	InstalledBinaryExists bool
	EdgeBHOPresent        bool
	EdgePolicyLocked      bool
	FCKEnabled            bool
	Adv64OptionPresent    bool
	Isolation64Enabled    bool
	DesktopShortcutExists bool
}

// IsProtectionActive reports whether IE resurrection is currently active via either
// IFEO runtime hooks or Win10 Native Registry FCK bypass.
func (s SystemStatus) IsProtectionActive() bool {
	if s.IEHookInstalled && s.InstalledBinaryExists {
		return true
	}
	if s.NativeFCKSupported && s.FCKEnabled {
		return true
	}
	return false
}
