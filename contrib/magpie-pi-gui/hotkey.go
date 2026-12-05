package main

// 全局快捷键：不管焦点在哪，按 Ctrl+Alt+M 都能把窗口叫出来。

const (
	wmHotkey = 0x0312 // WM_HOTKEY
	hotkeyID = 1

	modAlt      = 0x0001
	modControl  = 0x0002
	modNoRepeat = 0x4000

	vkM = 0x4D
)

var procRegisterHotKey = user32.NewProc("RegisterHotKey")

// registerHotkey 注册 Ctrl+Alt+M。失败时返回 false（多半是被别的程序占了）。
func registerHotkey(hwnd uintptr) bool {
	r, _, _ := procRegisterHotKey.Call(
		hwnd,
		hotkeyID,
		modControl|modAlt|modNoRepeat,
		vkM,
	)
	return r != 0
}
