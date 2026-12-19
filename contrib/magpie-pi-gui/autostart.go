package main

// 开机自启：写 HKCU\Software\Microsoft\Windows\CurrentVersion\Run。
// 用注册表 API 而不是 reg.exe —— 后者在这台机器上被安全策略拦了。

import (
	"os"

	"golang.org/x/sys/windows/registry"
)

const (
	runKeyPath = `Software\Microsoft\Windows\CurrentVersion\Run`
	runValue   = "magpie-pi-gui"
)

func autostartOn() bool {
	k, err := registry.OpenKey(registry.CURRENT_USER, runKeyPath, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	v, _, err := k.GetStringValue(runValue)
	return err == nil && v != ""
}

// toggleAutostart 翻转开关，返回翻转后的状态。
// 写进去的是带 --min 的完整命令行：开机时不弹窗口，只留托盘图标。
func toggleAutostart() bool {
	on := !autostartOn()
	k, err := registry.OpenKey(registry.CURRENT_USER, runKeyPath, registry.SET_VALUE)
	if err != nil {
		return !on
	}
	defer k.Close()

	if !on {
		_ = k.DeleteValue(runValue)
		return false
	}
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	if err := k.SetStringValue(runValue, `"`+exe+`" --min`); err != nil {
		return false
	}
	return true
}
