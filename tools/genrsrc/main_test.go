package main

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestParseVersion(t *testing.T) {
	v1, v2, v3, v4, str := parseVersion("v1.2.3-rc1")
	if v1 != 1 || v2 != 2 || v3 != 3 || v4 != 0 || str != "1.2.3.0" {
		t.Fatalf("unexpected parseVersion result: %d.%d.%d.%d (%s)", v1, v2, v3, v4, str)
	}
}

func TestBuildResourcesAndCOFF(t *testing.T) {
	items, err := buildResources(1, 1, 0, 0, "1.1.0.0")
	if err != nil {
		t.Fatalf("buildResources failed: %v", err)
	}
	if len(items) != 7 { // 4 icons + 1 group_icon + 1 version + 1 manifest
		t.Fatalf("expected 7 resource items, got %d", len(items))
	}

	for _, tc := range []struct {
		name    string
		machine uint16
		relType uint16
	}{
		{"amd64", machineAMD64, relAMD64Addr32NB},
		{"arm64", machineARM64, relARM64Addr32NB},
	} {
		coff := buildCOFF(tc.machine, tc.relType, items)
		if len(coff) < 60 {
			t.Fatalf("%s COFF too small: %d", tc.name, len(coff))
		}
		gotMachine := binary.LittleEndian.Uint16(coff[0:2])
		if gotMachine != tc.machine {
			t.Fatalf("%s machine mismatch: got 0x%X want 0x%X", tc.name, gotMachine, tc.machine)
		}
		if !bytes.Contains(coff, []byte("PerMonitorV2")) {
			t.Fatalf("%s COFF missing PerMonitorV2 manifest", tc.name)
		}
		if !bytes.Contains(coff, []byte{0x89, 'P', 'N', 'G'}) {
			t.Fatalf("%s COFF missing PNG icon payload", tc.name)
		}
	}
}
