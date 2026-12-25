package systray

/*
#cgo CFLAGS: -fobjc-arc
#cgo LDFLAGS: -framework Cocoa
#include <stdlib.h>
#include "systray_darwin.h"
*/
import "C"

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/wailsapp/wails/v2/pkg/runtime"
)

// activeManager receives the menu bar clicks. The menu bar item is process-wide, so there is at
// most one.
var activeManager atomic.Pointer[Manager]

// Manager shows Zen's icon in the macOS menu bar, with a menu to open the window, start or stop
// the proxy, and quit. Zen has a Dock icon only while its window is open: closing the window
// leaves it running in the menu bar, like other menu bar apps.
type Manager struct {
	appName     string
	mu          sync.Mutex
	proxyActive bool
	proxyStart  func()
	proxyStop   func()
	ctx         context.Context
}

func NewManager(appName string, proxyStart func(), proxyStop func()) (*Manager, error) {
	if appName == "" {
		return nil, errors.New("appName is empty")
	}
	if proxyStart == nil {
		return nil, errors.New("proxyStart is nil")
	}
	if proxyStop == nil {
		return nil, errors.New("proxyStop is nil")
	}

	return &Manager{
		appName:    appName,
		proxyStart: proxyStart,
		proxyStop:  proxyStop,
	}, nil
}

func (m *Manager) Init(ctx context.Context) error {
	m.ctx = ctx
	activeManager.Store(m)

	tooltip := C.CString(m.appName)
	defer C.free(unsafe.Pointer(tooltip))
	C.zen_systray_init(tooltip)
	C.zen_dock_follow_window()
	return nil
}

// Quit needs to be called on application quit.
func (m *Manager) Quit() {
	C.zen_systray_remove()
}

// OnProxyStarted should be called when the proxy gets started.
func (m *Manager) OnProxyStarted() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.proxyActive = true
	C.zen_systray_set_proxy_active(C.bool(true))
}

// OnProxyStopped should be called when the proxy gets stopped.
func (m *Manager) OnProxyStopped() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.proxyActive = false
	C.zen_systray_set_proxy_active(C.bool(false))
}

func (m *Manager) toggleProxy() {
	m.mu.Lock()
	active := m.proxyActive
	m.mu.Unlock()
	if active {
		m.proxyStop()
	} else {
		m.proxyStart()
	}
}

// The menu actions run on the main thread, which Wails needs free to carry out the calls below,
// so each one runs on its own goroutine.

//export zenSystrayOpen
func zenSystrayOpen() {
	if m := activeManager.Load(); m != nil {
		go func() {
			runtime.WindowUnminimise(m.ctx)
			runtime.Show(m.ctx)
			// Show only brings back a window that was closed. After a launch with the
			// window hidden, it has never been open.
			runtime.WindowShow(m.ctx)
		}()
	}
}

//export zenSystrayToggleProxy
func zenSystrayToggleProxy() {
	if m := activeManager.Load(); m != nil {
		go m.toggleProxy()
	}
}

//export zenSystrayQuit
func zenSystrayQuit() {
	if m := activeManager.Load(); m != nil {
		go runtime.Quit(m.ctx)
	}
}
