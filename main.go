package main

//go:generate go run ./tools/genrsrc -out .

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// fckBypassSBEGUID is the exact binary GUID {FDD5E421-3BB0-4119-B0EF-F7DE2C1C93E7}
// embedded inside Windows 10 ieframe.dll / inetcpl.cpl / iertutil.dll for
// FCK::FEATURE_BYPASS_SBE_FDD5E421. Stripped completely from Windows 11 binaries.
var (
	fckBypassSBEGUID  = []byte{0x21, 0xE4, 0xD5, 0xFD, 0xB0, 0x3B, 0x19, 0x41, 0xB0, 0xEF, 0xF7, 0xDE, 0x2C, 0x1C, 0x93, 0xE7}
	fckBypassSBENameU = encodeUTF16LE("FEATURE_BYPASS_SBE_FDD5E421")
)

// binaryHasBypassSBEFCK checks whether raw PE bytes contain the FEATURE_BYPASS_SBE_FDD5E421
// FCK GUID (for ieframe.dll / inetcpl.cpl) or UTF-16LE key name (for iertutil.dll).
func binaryHasBypassSBEFCK(raw []byte, requireName bool) bool {
	if !bytes.Contains(raw, fckBypassSBEGUID) {
		return false
	}
	if requireName && !bytes.Contains(raw, fckBypassSBENameU) {
		return false
	}
	return true
}

func printUsage() {
	fmt.Printf(`================================================================================
  ChronoTrident (时序三叉戟) %s [%s/%s]
  Zero-Tamper Runtime Subsystem Resurrector for Win10/11 & Hybrid Silicon
================================================================================
Usage:
  0. Launch Native Win32 GUI Installer (Default when double-clicked):
     chronotrident.exe [--gui]

  1. Smart Auto Install (Win10 x64: Native Registry-Only; Win11/WoA: IFEO):
     chronotrident.exe --install [--with-cpl]

  2. Force IFEO Debugger Hook Install (Survives all Windows Updates):
     chronotrident.exe --install-ifeo [--with-cpl]

  3. Force Win10 Native Registry-Only Install (No IFEO, No EXE deployed):
     chronotrident.exe --install-registry

  4. Uninstall (Cleanly reverts IFEO hooks & Win10 FCK bypass keys):
     chronotrident.exe --uninstall  (alias: --uninstall-ifeo)

  5. IFEO Debugger Trigger (Invoked automatically by Windows Kernel):
     chronotrident.exe --ifeo <TargetExePath> [Args...]

  6. Scan PE Binary (ieframe.dll / inetcpl.cpl / iexplore.exe) for Patch Points:
     chronotrident.exe --scan <file1.dll> [file2.cpl ...]

  7. Offline Disk Patch PE Binary (Updates PE CheckSum automatically):
     chronotrident.exe --patch-file <src.dll> [dst.dll]

  8. Show Version Information:
     chronotrident.exe --version
================================================================================
`, Version, runtime.GOOS, runtime.GOARCH)
}

func parseGUIOptions(args []string) GUIOptions {
	opts := GUIOptions{
		InstallOpts: InstallOptions{
			Mode:               ModeAuto,
			HookControlPanel:   true,
			RestoreAdv64Option: true,
			EnableIsolation64:  false,
			CreateDesktopIcon:  true,
		},
		UninstallOpt: UninstallOptions{
			RemoveDesktopIcon: true,
			RemoveInstalled:   true,
		},
	}
	for _, a := range args {
		switch a {
		case "--auto-install":
			opts.AutoAction = "install"
		case "--auto-uninstall":
			opts.AutoAction = "uninstall"
		case "--mode-fck":
			opts.InstallOpts.Mode = ModeNativeFCK
		case "--mode-ifeo":
			opts.InstallOpts.Mode = ModeIFEO
		case "--no-cpl":
			opts.InstallOpts.HookControlPanel = false
		case "--with-cpl":
			opts.InstallOpts.HookControlPanel = true
		case "--no-adv64":
			opts.InstallOpts.RestoreAdv64Option = false
		case "--iso64":
			opts.InstallOpts.EnableIsolation64 = true
		case "--no-shortcut":
			opts.InstallOpts.CreateDesktopIcon = false
		}
	}
	return opts
}

func main() {
	args := os.Args[1:]

	// Fast path: IFEO kernel interceptor must execute immediately with zero UI or console attachment.
	if len(args) > 0 && args[0] == "--ifeo" {
		os.Exit(RunIFEOInterceptor(args[1:]))
	}

	// Default double-click experience on Windows: launch Pure-Go Native Win32 GUI Installer.
	if len(args) == 0 {
		os.Exit(RunGUIInstaller(parseGUIOptions(nil)))
	}
	if args[0] == "--gui" {
		os.Exit(RunGUIInstaller(parseGUIOptions(args[1:])))
	}

	// CLI modes: attach to parent console when invoked from cmd.exe / PowerShell.
	attachParentConsole()

	switch args[0] {
	case "--version", "-v":
		fmt.Printf("ChronoTrident %s (commit %s, built %s, %s/%s)\n", Version, Commit, BuildDate, runtime.GOOS, runtime.GOARCH)

	case "--help", "-h", "/?":
		printUsage()

	case "--install":
		withCPL := true
		for _, a := range args[1:] {
			if a == "--no-cpl" {
				withCPL = false
			}
		}
		if err := InstallAuto(withCPL); err != nil {
			fmt.Fprintf(os.Stderr, "[-] Install error: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("[+] ChronoTrident installation completed.")

	case "--install-registry":
		err := InstallWithOptions(InstallOptions{
			Mode:               ModeNativeFCK,
			HookControlPanel:   false,
			RestoreAdv64Option: true,
			EnableIsolation64:  false,
			CreateDesktopIcon:  true,
			Logger:             func(s string) { fmt.Println(s) },
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "[-] Registry-Only Install error: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("[+] ChronoTrident Win10 Native Registry-Only mode enabled (zero IFEO hooks).")

	case "--install-ifeo":
		withCPL := false
		for _, a := range args[1:] {
			if a == "--with-cpl" || a == "-c" {
				withCPL = true
			}
		}
		if err := InstallIFEO(withCPL); err != nil {
			fmt.Fprintf(os.Stderr, "[-] InstallIFEO error: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("[+] ChronoTrident IFEO Hook installed! Internet Explorer & Homepage settings are now update-proof.")

	case "--uninstall", "--uninstall-ifeo":
		if err := UninstallIFEO(); err != nil {
			fmt.Fprintf(os.Stderr, "[-] Uninstall error: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("[+] ChronoTrident uninstalled cleanly.")

	case "--scan":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "[-] Please specify at least one PE file to scan.")
			os.Exit(1)
		}
		exitCode := 0
		for _, p := range args[1:] {
			fmt.Printf("\n[*] Scanning: %s\n", p)
			targets, err := LocateTargets(p)
			if err != nil {
				fmt.Fprintf(os.Stderr, "  [-] Error: %v\n", err)
				exitCode = 1
			}
			for _, t := range targets {
				fmt.Printf("  [+] %-47s | VA: 0x%09X | RVA: 0x%06X | RawOff: 0x%06X | Orig: %-12s -> Patch: %s\n",
					t.Name, t.VA, t.RVA, t.FileOffset,
					strings.ToUpper(hex.EncodeToString(t.OrigBytes)),
					strings.ToUpper(hex.EncodeToString(t.PatchBytes)),
				)
			}
		}
		os.Exit(exitCode)

	case "--patch-file":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "[-] Usage: --patch-file <src> [dst]")
			os.Exit(1)
		}
		src := args[1]
		dst := src + ".patched"
		if len(args) >= 3 {
			dst = args[2]
		} else {
			ext := filepath.Ext(src)
			base := strings.TrimSuffix(src, ext)
			dst = base + "_patched" + ext
		}
		targets, err := PatchPEFile(src, dst)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[-] PatchPEFile failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("[+] Successfully patched %s -> %s\n", src, dst)
		for _, t := range targets {
			fmt.Printf("  [*] Patched %-47s @ VA 0x%09X (FileOff 0x%06X): %s -> %s\n",
				t.Name, t.VA, t.FileOffset,
				strings.ToUpper(hex.EncodeToString(t.OrigBytes)),
				strings.ToUpper(hex.EncodeToString(t.PatchBytes)),
			)
		}

	default:
		printUsage()
	}
}
