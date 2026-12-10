//go:build windows

package main

import (
	"os/exec"

	"golang.org/x/sys/windows"
)

// hasConsole 判断当前进程是否附着控制台。
// Windows GUI 子系统（-H windowsgui）双击运行时没有控制台，据此识别"双击启动"。
func hasConsole() bool {
	var mode uint32
	return windows.GetConsoleMode(windows.Stdout, &mode) == nil
}

func openBrowser(url string) {
	_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
}
