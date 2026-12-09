//go:build !windows

package main

import (
	"fmt"
	"os"
	"runtime"
)

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "-v" || os.Args[1] == "--version") {
		fmt.Printf("ChronoTrident %s (commit %s, built %s, %s/%s)\n", Version, Commit, BuildDate, runtime.GOOS, runtime.GOARCH)
		return
	}
	fmt.Fprintf(os.Stderr, "ChronoTrident %s targets Windows (amd64/arm64). Cross-compile with GOOS=windows.\n", Version)
	os.Exit(1)
}
