package main

// Build metadata injected via -ldflags in GitHub Actions or local builds.
var (
	Version   = "v1.1.0"
	Commit    = "local"
	BuildDate = "unknown"
)

// InstallOptions controls what InstallWithOptions configures on the system.
type InstallOptions struct {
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
	Arch                  string
	IsAdmin               bool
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
