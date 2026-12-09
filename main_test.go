package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBinaryHasBypassSBEFCK(t *testing.T) {
	if binaryHasBypassSBEFCK([]byte("plain win11 binary without fck"), false) {
		t.Fatal("expected false for payload without GUID")
	}

	guidOnly := append([]byte("prefix"), fckBypassSBEGUID...)
	if !binaryHasBypassSBEFCK(guidOnly, false) {
		t.Fatal("expected true when GUID present and requireName=false")
	}
	if binaryHasBypassSBEFCK(guidOnly, true) {
		t.Fatal("expected false when GUID present without UTF-16LE name and requireName=true")
	}

	guidAndName := append(append([]byte{}, guidOnly...), fckBypassSBENameU...)
	if !binaryHasBypassSBEFCK(guidAndName, true) {
		t.Fatal("expected true when both GUID and UTF-16LE key name are present")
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

	// x86: 0x00 mov eax,[esp+4] (4B); 0x04 test eax,eax (2B); 0x06 jz rel8 (2B); 0x08 and dword [eax],0 (3B); 0x0B xor eax,eax (2B); inc eax; ret 4
	x86Target := 8 + int(int8(PatchX86CheckBrowseInProc[7]))
	if x86Target != 0x0B || PatchX86CheckBrowseInProc[x86Target] != 0x33 {
		t.Fatalf("PatchX86CheckBrowseInProc jz target invalid: lands at +0x%X (byte 0x%02X), want +0x0B (0x33)", x86Target, PatchX86CheckBrowseInProc[x86Target])
	}

	// ARM64: 0x00 cbz x2, #8 (0xB4000042 -> +8 bytes -> 0x08 mov w0,#1)
	if PatchARM64CheckBrowseInProc[0] != 0x42 || PatchARM64CheckBrowseInProc[3] != 0xB4 || PatchARM64CheckBrowseInProc[8] != 0x20 {
		t.Fatalf("PatchARM64CheckBrowseInProc cbz target mismatch: %X", PatchARM64CheckBrowseInProc)
	}
}

func TestLocateTargetsLocalSamples(t *testing.T) {
	parentDir := filepath.Dir(".")
	if wd, err := os.Getwd(); err == nil {
		parentDir = filepath.Dir(wd)
	}
	samples := []struct {
		name    string
		minHits int
	}{
		{"ieframe_win10_19041.7811.dll", 4},
		{"ieframe_win11_22621.7079.dll", 4},
		{"ieframe_win11_26100.9818.dll", 4},
		{"ieframe_arm64_28000.2952.dll", 6},
		{"ieframe_arm64_28000.3231.dll", 6},
		{"ieframe_chpe32_28000.3231.dll", 3},
		{"inetcpl_win10_19041.7802.cpl", 2},
		{"inetcpl_win11_22621.5415.cpl", 2},
		{"inetcpl_win11_26100.9818.cpl", 2},
		{"inetcpl_arm64_28000.2952.cpl", 4},
		{"inetcpl_chpe32_28000.3231.cpl", 2},
	}
	foundAny := false
	for _, s := range samples {
		full := filepath.Join(parentDir, s.name)
		if _, err := os.Stat(full); err != nil {
			continue
		}
		foundAny = true
		hits, err := LocateTargets(full)
		if err != nil {
			t.Fatalf("%s: LocateTargets error: %v", s.name, err)
		}
		if len(hits) < s.minHits {
			t.Fatalf("%s: got %d targets, want >= %d", s.name, len(hits), s.minHits)
		}
		t.Logf("%-32s -> %d targets (%s)", s.name, len(hits), hits[0].Arch)
	}
	if !foundAny {
		t.Skip("no local UUP PE samples present (CI environment)")
	}
}
