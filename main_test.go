package main

import (
	"os"
	"testing"
)

func TestParseGUIOptions(t *testing.T) {
	opts := parseGUIOptions([]string{"--auto-install", "--mode-fck", "--no-cpl", "--iso64", "--no-shortcut"})
	if opts.AutoAction != "install" {
		t.Fatalf("expected install, got %q", opts.AutoAction)
	}
	if opts.InstallOpts.Mode != ModeNativeFCK {
		t.Fatalf("expected ModeNativeFCK, got %q", opts.InstallOpts.Mode)
	}
	if opts.InstallOpts.HookControlPanel {
		t.Fatal("expected HookControlPanel=false")
	}
	if !opts.InstallOpts.RestoreAdv64Option {
		t.Fatal("expected RestoreAdv64Option=true")
	}
	if !opts.InstallOpts.EnableIsolation64 {
		t.Fatal("expected EnableIsolation64=true")
	}
	if opts.InstallOpts.CreateDesktopIcon {
		t.Fatal("expected CreateDesktopIcon=false")
	}

	optsIFEO := parseGUIOptions([]string{"--auto-install", "--mode-ifeo", "--with-cpl"})
	if optsIFEO.InstallOpts.Mode != ModeIFEO || !optsIFEO.InstallOpts.HookControlPanel {
		t.Fatalf("expected ModeIFEO with HookControlPanel=true, got %+v", optsIFEO.InstallOpts)
	}
}

func TestBinaryHasBypassSBEFCK(t *testing.T) {
	// Synthetic fixtures
	if binaryHasBypassSBEFCK([]byte("random pe bytes"), false) {
		t.Fatal("unexpected true on empty fixture")
	}
	if !binaryHasBypassSBEFCK(append([]byte("hdr"), fckBypassSBEGUID...), false) {
		t.Fatal("expected true when GUID present and requireName=false")
	}
	if binaryHasBypassSBEFCK(append([]byte("hdr"), fckBypassSBEGUID...), true) {
		t.Fatal("expected false when GUID present without UTF-16LE name and requireName=true")
	}
	full := append(append([]byte("hdr"), fckBypassSBEGUID...), fckBypassSBENameU...)
	if !binaryHasBypassSBEFCK(full, true) {
		t.Fatal("expected true when both GUID and UTF-16LE name present")
	}

	// Optional real-world UUP samples when present in local research directory
	samples := []struct {
		path        string
		requireName bool
		want        bool
	}{
		{"../ieframe_win10_19041.7811.dll", false, true},
		{"../inetcpl_win10_19041.7802.cpl", false, true},
		{"../iertutil_win10_19041.7663.dll", true, true},
		{"../ieframe_win11_22621.7079.dll", false, false},
		{"../ieframe_win11_26100.9818.dll", false, false},
	}
	for _, s := range samples {
		raw, err := os.ReadFile(s.path)
		if err != nil {
			continue // Not present in CI checkout
		}
		if got := binaryHasBypassSBEFCK(raw, s.requireName); got != s.want {
			t.Errorf("%s: binaryHasBypassSBEFCK(requireName=%v) = %v, want %v", s.path, s.requireName, got, s.want)
		}
	}
}

func TestSystemStatusProtectionActive(t *testing.T) {
	if (SystemStatus{NativeFCKSupported: true, FCKEnabled: false}).IsProtectionActive() {
		t.Fatal("expected false when FCK disabled and no IFEO")
	}
	if !(SystemStatus{NativeFCKSupported: true, FCKEnabled: true}).IsProtectionActive() {
		t.Fatal("expected true when Win10 Native FCK active")
	}
	if (SystemStatus{NativeFCKSupported: false, FCKEnabled: true}).IsProtectionActive() {
		t.Fatal("expected false on Win11 when only FCK registry exists without IFEO")
	}
	if !(SystemStatus{IEHookInstalled: true, InstalledBinaryExists: true}).IsProtectionActive() {
		t.Fatal("expected true when IFEO active with binary present")
	}
}

func TestPatchShellcodeBranchTargets(t *testing.T) {
	// x64: 0x00 test r8,r8 (3B); 0x03 jz rel8 (2B); 0x05 and dword [r8],0 (4B); 0x09 mov eax,1 (5B); 0x0E ret (1B)
	if len(PatchX64CheckBrowseInProc) != 15 {
		t.Fatalf("unexpected PatchX64CheckBrowseInProc length: %d", len(PatchX64CheckBrowseInProc))
	}
	x64Target := 5 + int(int8(PatchX64CheckBrowseInProc[4]))
	if x64Target != 9 || PatchX64CheckBrowseInProc[x64Target] != 0xB8 {
		t.Fatalf("PatchX64CheckBrowseInProc jz target invalid: lands at +0x%X (byte 0x%02X), want +0x09 (0xB8)", x64Target, PatchX64CheckBrowseInProc[x64Target])
	}

	// x86: 0x00 mov eax,[esp+4] (4B); 0x04 test eax,eax (2B); 0x06 jz rel8 (2B); 0x08 and dword [eax],0 (3B); 0x0B xor eax,eax (2B)
	x86Target := 8 + int(int8(PatchX86CheckBrowseInProc[7]))
	if x86Target != 0x0B || PatchX86CheckBrowseInProc[x86Target] != 0x33 {
		t.Fatalf("PatchX86CheckBrowseInProc jz target invalid: lands at +0x%X (byte 0x%02X), want +0x0B (0x33)", x86Target, PatchX86CheckBrowseInProc[x86Target])
	}

	// ARM64: 0x00 cbz x2, #8 (0xB4000042 -> imm19=2 -> +8 bytes -> 0x08 mov w0,#1)
	if PatchARM64CheckBrowseInProc[0] != 0x42 || PatchARM64CheckBrowseInProc[3] != 0xB4 || PatchARM64CheckBrowseInProc[8] != 0x20 {
		t.Fatalf("PatchARM64CheckBrowseInProc cbz target mismatch: %X", PatchARM64CheckBrowseInProc)
	}
}
