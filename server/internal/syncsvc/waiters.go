package syncsvc

import "sync"

type vaultKey struct{ owner, vault string }

type vaultWaiters struct {
	changed chan struct{}
	refs    int
}

// waiterHub wakes long-poll requests when a vault changes. Entries exist only while somebody waits.
type waiterHub struct {
	mu       sync.Mutex
	vaults   map[vaultKey]*vaultWaiters
	stopped  chan struct{}
	stopOnce sync.Once
}

func newWaiterHub() *waiterHub {
	return &waiterHub{
		vaults:  make(map[vaultKey]*vaultWaiters),
		stopped: make(chan struct{}),
	}
}

// subscribe returns a channel that is closed on the vault's next change. Call release when done.
func (h *waiterHub) subscribe(owner, vault string) (changed <-chan struct{}, release func()) {
	key := vaultKey{owner, vault}
	h.mu.Lock()
	defer h.mu.Unlock()
	w := h.vaults[key]
	if w == nil {
		w = &vaultWaiters{changed: make(chan struct{})}
		h.vaults[key] = w
	}
	w.refs++
	return w.changed, func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		w.refs--
		// notify may have replaced the entry already; only remove our own.
		if w.refs == 0 && h.vaults[key] == w {
			delete(h.vaults, key)
		}
	}
}

func (h *waiterHub) notify(owner, vault string) {
	key := vaultKey{owner, vault}
	h.mu.Lock()
	defer h.mu.Unlock()
	if w := h.vaults[key]; w != nil {
		delete(h.vaults, key)
		close(w.changed)
	}
}

func (h *waiterHub) stop() {
	h.stopOnce.Do(func() { close(h.stopped) })
}
