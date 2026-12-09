//go:build !windows

package main

import (
	"fmt"
	"runtime"
)

func attachParentConsole() {}

func RunIFEOInterceptor(targetArgs []string) int {
	fmt.Println("[!] IFEO live process debugger mode is only supported on Windows.")
	return 1
}

func InstallIFEO(alsoHookControlPanel bool) error {
	return fmt.Errorf("IFEO registry installation is only supported on Windows")
}

func InstallAuto(alsoHookControlPanel bool) error {
	return fmt.Errorf("ChronoTrident installation is only supported on Windows")
}

func InstallWithOptions(opts InstallOptions) error {
	return fmt.Errorf("ChronoTrident installation is only supported on Windows")
}

func UninstallIFEO() error {
	return fmt.Errorf("ChronoTrident uninstallation is only supported on Windows")
}

func UninstallWithOptions(opts UninstallOptions) error {
	return fmt.Errorf("ChronoTrident uninstallation is only supported on Windows")
}

func IsElevated() bool { return false }

func QuerySystemStatus() SystemStatus {
	return SystemStatus{
		OSName:          runtime.GOOS,
		Arch:            runtime.GOARCH,
		RecommendedMode: ModeIFEO,
	}
}

func RunGUIInstaller(opts GUIOptions) int {
	fmt.Println("[!] Native Win32 GUI installer is only supported on Windows.")
	printUsage()
	return 0
}
