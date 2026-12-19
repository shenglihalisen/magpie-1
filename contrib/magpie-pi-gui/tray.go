package main

// 托盘图标与窗口过程子类化。
//
// go-webview2 的 Run() 里是完整的 GetMessage → TranslateMessage → DispatchMessage 循环，
// 所以只要把窗口过程换成自己的，就能收到托盘回调、WM_CLOSE、按键消息，
// 不需要 fork 那个库。
//
// 换个过程（SetWindowLongPtr(GWLP_WNDPROC)）之后，没处理的消息一律
// CallWindowProc 转给原来的过程，WebView2 自己的行为不受影响。

import (
	"sync"
	"syscall"
	"unsafe"
)

const (
	wmTray          = 0x8000 + 100 // WM_APP + 100，避开库自己用的 WM_APP
	wmClose         = 0x0010
	wmKeyDown       = 0x0100
	wmLButtonDblClk = 0x0203
	wmRButtonUp     = 0x0205
	vkControl       = 0x11
	vkR             = 0x52
	vk0             = 0x30
	vkOemPlus       = 0xBB // 主键盘的 = / +
	vkOemMinus      = 0xBD
	vkAdd           = 0x6B // 小键盘 +
	vkSubtract      = 0x6D

	swHide = 0
	swShow = 5

	nimAdd     = 0x00000000
	nimModify  = 0x00000001
	nimDelete  = 0x00000002
	nifMessage = 0x00000001
	nifIcon    = 0x00000002
	nifTip     = 0x00000004

	idiApplication = 32512 // IDI_APPLICATION

	mfString       = 0x00000000
	mfSeparator    = 0x00000800
	mfChecked      = 0x00000008
	tpmRightButton = 0x0002
	tpmReturnCmd   = 0x0100

	cmdShow      = 1
	cmdReload    = 2
	cmdAutostart = 3
	cmdClearAll  = 4
	cmdRestartPi = 5
	cmdOpenLog   = 6
	cmdQuit      = 7
)

// notifyIconData 对应 NOTIFYICONDATAW。字段顺序与对齐按 x64 SDK 定义，
// cbSize 用 unsafe.Sizeof 算，别手写常数。
type notifyIconData struct {
	CbSize           uint32
	HWnd             uintptr
	UID              uint32
	UFlags           uint32
	UCallbackMessage uint32
	HIcon            uintptr
	SzTip            [128]uint16
	DwState          uint32
	DwStateMask      uint32
	SzInfo           [256]uint16
	UVersion         uint32
	SzInfoTitle      [64]uint16
	DwInfoFlags      uint32
	GuidItem         [16]byte
	HBalloonIcon     uintptr
}

type winPoint struct{ X, Y int32 }

var (
	shell32  = syscall.NewLazyDLL("shell32.dll")
	kernel32 = syscall.NewLazyDLL("kernel32.dll")

	procShellNotifyIconW    = shell32.NewProc("Shell_NotifyIconW")
	procSetWindowLongPtrW   = user32.NewProc("SetWindowLongPtrW")
	procCallWindowProcW     = user32.NewProc("CallWindowProcW")
	procLoadIconW           = user32.NewProc("LoadIconW")
	procCreatePopupMenu     = user32.NewProc("CreatePopupMenu")
	procAppendMenuW         = user32.NewProc("AppendMenuW")
	procTrackPopupMenu      = user32.NewProc("TrackPopupMenu")
	procDestroyMenu         = user32.NewProc("DestroyMenu")
	procGetCursorPos        = user32.NewProc("GetCursorPos")
	procSetForegroundWindow = user32.NewProc("SetForegroundWindow")
	procShowWindow          = user32.NewProc("ShowWindow")
	procIsWindowVisible     = user32.NewProc("IsWindowVisible")
	procGetKeyState         = user32.NewProc("GetKeyState")
	procPostMessageW        = user32.NewProc("PostMessageW")

	// trayMu 保护 trayNID 与 trayOn：
	// setupTray/removeTray 在启动和退出时跑，setTrayTip 却可能从
	// watchUpstream 那个 goroutine 里调，三方会撞在同一个结构体上。
	trayMu     sync.Mutex
	trayHWnd   uintptr
	oldProc    uintptr
	trayNID    notifyIconData
	trayOn     bool
	wndProcCB  uintptr
	trayHandle *webviewHandle // 由 main 填入，供菜单回调使用

	// GWLP_WNDPROC = -4。常量不能写 -4（uintptr 装不下），用补码写法
	gwlWndProc = ^uintptr(3)
)

// webviewHandle 把主程序需要的东西收在一起，避免托盘代码直接依赖 webview2 包。
type webviewHandle struct {
	Show            func()
	Hide            func()
	Reload          func()
	Quit            func()
	Autostart       func() bool // 返回当前是否已设置开机自启
	ToggleAutostart func() bool
	ClearCache      func() bool   // 清空静态缓存并重载
	RestartPi       func() string // 重启远端 magpie，返回一句话结果
	OpenLog         func()
	Zoom            func(delta int) // +1 放大、-1 缩小、0 复位
}

func fillUTF16(dst []uint16, s string) {
	u, err := syscall.UTF16FromString(s)
	if err != nil {
		return
	}
	copy(dst[:len(dst)-1], u)
}

// setupTray 子类化窗口并挂上托盘图标。
func setupTray(hwnd uintptr, tip string, h *webviewHandle) {
	trayMu.Lock()
	defer trayMu.Unlock()
	if trayOn || hwnd == 0 {
		return
	}
	trayHandle = h
	trayHWnd = hwnd

	// NewCallback 每个函数只能建一次，重复调用会 panic
	if wndProcCB == 0 {
		wndProcCB = syscall.NewCallback(wndProc)
	}
	oldProc, _, _ = procSetWindowLongPtrW.Call(hwnd, uintptr(gwlWndProc), wndProcCB)

	trayNID = notifyIconData{}
	trayNID.CbSize = uint32(unsafe.Sizeof(trayNID))
	trayNID.HWnd = hwnd
	trayNID.UID = 1
	trayNID.UFlags = nifMessage | nifIcon | nifTip
	trayNID.UCallbackMessage = wmTray
	// 图标从本 exe 的资源段取（magpie.rc 里 ID 是 1），
	// 这样任务栏和托盘都是 magpie 的鸟，而不是系统的默认图标。
	hInst, _, _ := kernel32.NewProc("GetModuleHandleW").Call(0)
	trayNID.HIcon, _, _ = procLoadIconW.Call(hInst, 1)
	if trayNID.HIcon == 0 {
		// 资源没编进去（比如漏了 .syso）就退回系统图标，别留个空白
		trayNID.HIcon, _, _ = procLoadIconW.Call(0, idiApplication)
	}
	fillUTF16(trayNID.SzTip[:], tip)

	procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&trayNID)))
	trayOn = true
}

func removeTray() {
	trayMu.Lock()
	defer trayMu.Unlock()
	if !trayOn {
		return
	}
	procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&trayNID)))
	trayOn = false
}

// setTrayTip 换掉鼠标悬停时显示的那行字，用来报告连接状态。
func setTrayTip(tip string) {
	trayMu.Lock()
	defer trayMu.Unlock()
	if !trayOn {
		return
	}
	fillUTF16(trayNID.SzTip[:], tip)
	trayNID.UFlags = nifTip | nifIcon
	procShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&trayNID)))
	trayNID.UFlags = nifMessage | nifIcon | nifTip
}

func wndProc(hwnd, msg, wp, lp uintptr) uintptr {
	switch msg {
	case wmTray:
		switch lp {
		case wmRButtonUp:
			showTrayMenu(hwnd)
		case wmLButtonDblClk:
			if trayHandle != nil && trayHandle.Show != nil {
				trayHandle.Show()
			}
		}
		return 0

	case wmClose:
		// 点关闭收进托盘，不退出。真要退出走托盘菜单。
		procShowWindow.Call(hwnd, swHide)
		return 0

	case wmHotkey:
		// 全局快捷键：窗口藏着就调出来，已经在前面就收到后面去
		if wp == hotkeyID && trayHandle != nil && trayHandle.Show != nil {
			if visible, _, _ := procIsWindowVisible.Call(hwnd); visible != 0 {
				procShowWindow.Call(hwnd, swHide)
			} else {
				trayHandle.Show()
			}
			return 0
		}

	case wmKeyDown:
		ks, _, _ := procGetKeyState.Call(vkControl)
		ctrl := int16(ks) < 0
		if !ctrl || trayHandle == nil {
			break
		}
		switch wp {
		case vkR:
			if trayHandle.Reload != nil {
				trayHandle.Reload()
			}
			return 0
		case vkOemPlus, vkAdd:
			if trayHandle.Zoom != nil {
				trayHandle.Zoom(+1)
			}
			return 0
		case vkOemMinus, vkSubtract:
			if trayHandle.Zoom != nil {
				trayHandle.Zoom(-1)
			}
			return 0
		case vk0:
			if trayHandle.Zoom != nil {
				trayHandle.Zoom(0) // 0 表示复位
			}
			return 0
		}
	}

	r, _, _ := procCallWindowProcW.Call(oldProc, hwnd, msg, wp, lp)
	return r
}

func appendMenuItem(hMenu uintptr, flags, id uintptr, text string) {
	u, _ := syscall.UTF16PtrFromString(text)
	procAppendMenuW.Call(hMenu, flags, id, uintptr(unsafe.Pointer(u)))
}

func showTrayMenu(hwnd uintptr) {
	hMenu, _, _ := procCreatePopupMenu.Call()
	if hMenu == 0 {
		return
	}
	defer procDestroyMenu.Call(hMenu)

	appendMenuItem(hMenu, mfString, cmdShow, "显示窗口\tCtrl+Alt+M")
	appendMenuItem(hMenu, mfString, cmdReload, "重新加载\tCtrl+R")
	appendMenuItem(hMenu, mfString, cmdClearAll, "清缓存并重载")
	appendMenuItem(hMenu, mfSeparator, 0, "")
	appendMenuItem(hMenu, mfString, cmdRestartPi, "重启 Pi 上的 magpie")
	appendMenuItem(hMenu, mfString, cmdOpenLog, "查看代理日志")

	if trayHandle != nil && trayHandle.Autostart != nil {
		flags := uintptr(mfString)
		if trayHandle.Autostart() {
			flags |= mfChecked
		}
		appendMenuItem(hMenu, mfSeparator, 0, "")
		appendMenuItem(hMenu, flags, cmdAutostart, "开机启动")
	}
	appendMenuItem(hMenu, mfSeparator, 0, "")
	appendMenuItem(hMenu, mfString, cmdQuit, "退出")

	var pt winPoint
	procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	// 不 SetForegroundWindow 的话，菜单点外面不会消失
	procSetForegroundWindow.Call(hwnd)

	cmd, _, _ := procTrackPopupMenu.Call(
		hMenu,
		tpmRightButton|tpmReturnCmd,
		uintptr(pt.X), uintptr(pt.Y),
		0, hwnd, 0,
	)

	// 菜单结束后把前台还给窗口，否则托盘图标会收不到下一次点击
	procPostMessageW.Call(hwnd, 0 /*WM_NULL*/, 0, 0)

	switch cmd {
	case cmdShow:
		if trayHandle != nil && trayHandle.Show != nil {
			trayHandle.Show()
		}
	case cmdReload:
		if trayHandle != nil && trayHandle.Reload != nil {
			trayHandle.Reload()
		}
	case cmdAutostart:
		if trayHandle != nil && trayHandle.ToggleAutostart != nil {
			trayHandle.ToggleAutostart()
		}
	case cmdClearAll:
		if trayHandle != nil && trayHandle.ClearCache != nil {
			trayHandle.ClearCache()
		}
	case cmdRestartPi:
		if trayHandle != nil && trayHandle.RestartPi != nil {
			// 放后台跑：这要 SSH 过去执行命令，最长能等 8 秒（ConnectTimeout），
			// 同步跑会把 UI 线程卡住，菜单关掉后窗口没反应。
			setTrayTip("正在重启 Pi 上的 magpie…")
			go func() {
				if note := trayHandle.RestartPi(); note != "" {
					setTrayTip(note)
				}
			}()
		}
	case cmdOpenLog:
		if trayHandle != nil && trayHandle.OpenLog != nil {
			trayHandle.OpenLog()
		}
	case cmdQuit:
		if trayHandle != nil && trayHandle.Quit != nil {
			trayHandle.Quit()
		}
	}
}

func ctrlPressed() bool {
	ks, _, _ := procGetKeyState.Call(vkControl)
	return int16(ks) < 0
}

func windowVisible(hwnd uintptr) bool {
	r, _, _ := procIsWindowVisible.Call(hwnd)
	return r != 0
}
