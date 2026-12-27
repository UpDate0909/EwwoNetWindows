//go:build windows

package main

import (
	"fmt"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	wmDestroy         = 0x0002
	wmClose           = 0x0010
	wmQueryEndSession = 0x0011
	wmEndSession      = 0x0016

	wsOverlapped = 0x00000000

	ctrlCEvent        = 0
	ctrlBreakEvent    = 1
	ctrlCloseEvent    = 2
	ctrlLogoffEvent   = 5
	ctrlShutdownEvent = 6

	shutdownCleanupWait = 4500 * time.Millisecond
)

var (
	modUser32               = windows.NewLazySystemDLL("user32.dll")
	procRegisterClassExW    = modUser32.NewProc("RegisterClassExW")
	procUnregisterClassW    = modUser32.NewProc("UnregisterClassW")
	procCreateWindowExW     = modUser32.NewProc("CreateWindowExW")
	procDestroyWindow       = modUser32.NewProc("DestroyWindow")
	procDefWindowProcW      = modUser32.NewProc("DefWindowProcW")
	procGetMessageW         = modUser32.NewProc("GetMessageW")
	procTranslateMessage    = modUser32.NewProc("TranslateMessage")
	procDispatchMessageW    = modUser32.NewProc("DispatchMessageW")
	procPostMessageW        = modUser32.NewProc("PostMessageW")
	procPostQuitMessage     = modUser32.NewProc("PostQuitMessage")
	modKernel32Shutdown     = windows.NewLazySystemDLL("kernel32.dll")
	procGetModuleHandleW    = modKernel32Shutdown.NewProc("GetModuleHandleW")
	procSetConsoleCtrlHndlr = modKernel32Shutdown.NewProc("SetConsoleCtrlHandler")
)

type wndClassExW struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     windows.Handle
	hIcon         windows.Handle
	hCursor       windows.Handle
	hbrBackground windows.Handle
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       windows.Handle
}

type winMSG struct {
	hwnd    windows.Handle
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      struct{ x, y int32 }
}

type shutdownMonitor struct {
	onShutdown  func()
	cleanupDone <-chan struct{}
	hwnd        atomic.Uintptr
	stopped     atomic.Bool
	wg          sync.WaitGroup
}

var (
	shutdownCBOnce sync.Once
	wndProcCB      uintptr
	consoleCtrlCB  uintptr

	monitorSeq  atomic.Uint64
	activeMonMu sync.RWMutex
	activeMon   *shutdownMonitor
)

func initShutdownCallbacks() {
	shutdownCBOnce.Do(func() {
		wndProcCB = syscall.NewCallback(shutdownWndProc)
		consoleCtrlCB = syscall.NewCallback(consoleCtrlHandler)
	})
}

func currentShutdownMonitor() *shutdownMonitor {
	activeMonMu.RLock()
	defer activeMonMu.RUnlock()
	return activeMon
}

func (m *shutdownMonitor) trigger() {
	if m != nil && m.onShutdown != nil {
		m.onShutdown()
	}
}

func (m *shutdownMonitor) waitCleanup() {
	if m == nil || m.cleanupDone == nil {
		return
	}
	timer := time.NewTimer(shutdownCleanupWait)
	defer timer.Stop()
	select {
	case <-m.cleanupDone:
	case <-timer.C:
	}
}

func shutdownWndProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	switch msg {
	case wmQueryEndSession:
		if mon := currentShutdownMonitor(); mon != nil {
			mon.trigger()
		}
		return 1
	case wmEndSession:
		if wParam != 0 {
			if mon := currentShutdownMonitor(); mon != nil {
				mon.trigger()
				mon.waitCleanup()
			}
		}
		return 0
	case wmClose:
		_, _, _ = procDestroyWindow.Call(hwnd)
		return 0
	case wmDestroy:
		_, _, _ = procPostQuitMessage.Call(0)
		return 0
	default:
		ret, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
		return ret
	}
}

func consoleCtrlHandler(ctrlType uint32) uintptr {
	switch ctrlType {
	case ctrlCloseEvent, ctrlLogoffEvent, ctrlShutdownEvent:
		if mon := currentShutdownMonitor(); mon != nil {
			mon.trigger()
			mon.waitCleanup()
		}
		return 1
	case ctrlCEvent, ctrlBreakEvent:
		if mon := currentShutdownMonitor(); mon != nil {
			mon.trigger()
		}
		return 0
	default:
		return 0
	}
}

// startShutdownMonitor creates an unshown top-level Win32 message window for WM_QUERYENDSESSION /
// WM_ENDSESSION and registers SetConsoleCtrlHandler so Windows logoff/shutdown/console-close
// restores OS DNS/proxy/TUN before termination. Call stop() only after closing cleanupDone.
func startShutdownMonitor(onShutdown func(), cleanupDone <-chan struct{}) (stop func()) {
	initShutdownCallbacks()

	mon := &shutdownMonitor{
		onShutdown:  onShutdown,
		cleanupDone: cleanupDone,
	}

	activeMonMu.Lock()
	activeMon = mon
	activeMonMu.Unlock()

	ctrlInstalled := false
	if procSetConsoleCtrlHndlr.Find() == nil {
		if r, _, _ := procSetConsoleCtrlHndlr.Call(consoleCtrlCB, 1); r != 0 {
			ctrlInstalled = true
		}
	}

	readyCh := make(chan struct{})
	mon.wg.Add(1)
	go func() {
		defer mon.wg.Done()
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		seq := monitorSeq.Add(1)
		className := fmt.Sprintf("EwwoNetShutdownMonitor_%d_%d", os.Getpid(), seq)
		classPtr, err := windows.UTF16PtrFromString(className)
		if err != nil {
			close(readyCh)
			return
		}
		winPtr, err := windows.UTF16PtrFromString("EwwoNetShutdownMonitor")
		if err != nil {
			close(readyCh)
			return
		}

		var hInst windows.Handle
		if procGetModuleHandleW.Find() == nil {
			h, _, _ := procGetModuleHandleW.Call(0)
			hInst = windows.Handle(h)
		}

		wc := wndClassExW{
			cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
			lpfnWndProc:   wndProcCB,
			hInstance:     hInst,
			lpszClassName: classPtr,
		}
		if atom, _, _ := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); atom == 0 {
			close(readyCh)
			return
		}
		defer func() {
			_, _, _ = procUnregisterClassW.Call(uintptr(unsafe.Pointer(classPtr)), uintptr(hInst))
		}()

		// Must be a top-level hidden window (hwndParent=0, not HWND_MESSAGE) to receive WM_QUERYENDSESSION/WM_ENDSESSION broadcasts.
		hwnd, _, _ := procCreateWindowExW.Call(
			0,
			uintptr(unsafe.Pointer(classPtr)),
			uintptr(unsafe.Pointer(winPtr)),
			wsOverlapped,
			0, 0, 0, 0,
			0,
			0,
			uintptr(hInst),
			0,
		)
		if hwnd == 0 {
			close(readyCh)
			return
		}
		mon.hwnd.Store(hwnd)
		close(readyCh)

		var m winMSG
		for {
			ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
			status := int32(ret)
			if status == 0 || status == -1 {
				break
			}
			_, _, _ = procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
			_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
		}
		mon.hwnd.Store(0)
	}()

	<-readyCh

	return func() {
		if !mon.stopped.CompareAndSwap(false, true) {
			return
		}
		if ctrlInstalled && procSetConsoleCtrlHndlr.Find() == nil {
			_, _, _ = procSetConsoleCtrlHndlr.Call(consoleCtrlCB, 0)
		}
		if hwnd := mon.hwnd.Load(); hwnd != 0 && procPostMessageW.Find() == nil {
			_, _, _ = procPostMessageW.Call(hwnd, wmClose, 0, 0)
		}
		mon.wg.Wait()

		activeMonMu.Lock()
		if activeMon == mon {
			activeMon = nil
		}
		activeMonMu.Unlock()
	}
}
