// Package clipboard copies text to the system clipboard and clears it again
// after a timeout, but only if the clipboard still holds that text.
//
// Backends:
//   - Windows: native Win32 API via the C++ layer; the text is excluded from
//     clipboard history (Win+V) and cloud clipboard sync;
//   - macOS: pbcopy / pbpaste;
//   - Linux: wl-copy / wl-paste (Wayland), xclip or xsel (X11).
package clipboard

import (
	"errors"
	"sync"
	"time"

	"bestencryption/internal/securemem"
)

// DefaultTimeout is how long copied secrets stay on the clipboard.
const DefaultTimeout = 30 * time.Second

// ErrUnavailable is returned when no clipboard is available (for example on
// a server without a desktop session).
var ErrUnavailable = errors.New("no clipboard available (on Linux install wl-clipboard, xclip or xsel)")

// Guard tracks one copied secret and clears it from the clipboard.
type Guard struct {
	mu    sync.Mutex
	data  *securemem.Buffer
	timer *time.Timer
}

var (
	registryMu sync.Mutex
	registry   = map[*Guard]struct{}{}
)

// Copy puts data on the clipboard and clears it after timeout. The data is
// kept in secure memory only to check that the clipboard still holds it.
func Copy(data []byte, timeout time.Duration) (*Guard, error) {
	if err := write(data); err != nil {
		return nil, err
	}
	buf, err := securemem.FromBytes(data)
	if err != nil {
		_ = clearIfEqual(data)
		return nil, err
	}
	g := &Guard{data: buf}
	g.timer = time.AfterFunc(timeout, g.Clear)

	registryMu.Lock()
	registry[g] = struct{}{}
	registryMu.Unlock()
	return g, nil
}

// Clear removes the secret from the clipboard now if it is still there.
// Safe to call more than once.
func (g *Guard) Clear() {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.data == nil {
		return
	}
	g.timer.Stop()
	_ = clearIfEqual(g.data.Bytes())
	g.data.Destroy()
	g.data = nil

	registryMu.Lock()
	delete(registry, g)
	registryMu.Unlock()
}

// ClearAll clears every pending secret. Call it before the program exits,
// including on Ctrl+C.
func ClearAll() {
	registryMu.Lock()
	guards := make([]*Guard, 0, len(registry))
	for g := range registry {
		guards = append(guards, g)
	}
	registryMu.Unlock()
	for _, g := range guards {
		g.Clear()
	}
}
