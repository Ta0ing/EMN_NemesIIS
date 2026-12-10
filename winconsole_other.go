//go:build !windows

package main

import (
	"os/exec"
	"runtime"
)

func hasConsole() bool { return true }

func openBrowser(url string) {
	if runtime.GOOS == "darwin" {
		_ = exec.Command("open", url).Start()
	} else {
		_ = exec.Command("xdg-open", url).Start()
	}
}
