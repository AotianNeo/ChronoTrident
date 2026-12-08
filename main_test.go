package main

import "testing"

func TestParseGUIOptions(t *testing.T) {
	opts := parseGUIOptions([]string{"--auto-install", "--no-cpl", "--iso64", "--no-shortcut"})
	if opts.AutoAction != "install" {
		t.Fatalf("expected install, got %q", opts.AutoAction)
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
}
