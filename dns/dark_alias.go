package dns

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/component/uplink"
)

// The Darwin host supplies ordered sleep/full-wake transitions independently
// of logging. Only live, identical UDP retransmissions share a reply budget.
// No query or answer survives the transaction.
type darkAliasWindow struct {
	mu    sync.Mutex
	live  map[darkKey]*darkExchange
	until int64
	done  chan struct{}
}

var darkAliases atomic.Pointer[darkAliasWindow]

func SetAliasSleep(asleep bool) {
	var w *darkAliasWindow
	if asleep {
		w = &darkAliasWindow{live: make(map[darkKey]*darkExchange), until: time.Now().Unix() + 600, done: make(chan struct{})}
	}
	resolver.TrackTunRetransmissions(asleep)
	if prev := darkAliases.Swap(w); prev != nil {
		close(prev.done)
	}
}

type darkKey struct {
	r      *Resolver
	packet resolver.TunUDPTransaction
}
type darkExchange struct {
	latest           context.Context
	count            int
	repeated, sealed bool
}
type darkRequest struct {
	window *darkAliasWindow
	key    darkKey
	group  *darkExchange
}

func (w *darkAliasWindow) active() bool {
	return w != nil && darkAliases.Load() == w && time.Now().Unix() < w.until && uplink.Current() == nil
}

const minDarkBudget = 150 * time.Millisecond

func (r *Resolver) trackDark(ctx context.Context, trace *resolver.WakeDNSQuery) *darkRequest {
	w := darkAliases.Load()
	if !w.active() {
		return nil
	}
	packet, ok := resolver.TunTransaction(ctx)
	deadline, limited := ctx.Deadline()
	if !ok || !limited || ctx.Err() != nil || time.Until(deadline) < minDarkBudget || time.Until(deadline) > resolver.DefaultDnsRelayTimeout {
		return nil
	}
	k := darkKey{r, packet}
	w.mu.Lock()
	g := w.live[k]
	if g == nil {
		if len(w.live) >= 32 {
			w.mu.Unlock()
			return nil
		}
		g = &darkExchange{}
		w.live[k] = g
	} else {
		last, _ := g.latest.Deadline()
		if g.sealed || g.latest.Err() != nil || !deadline.After(last) || g.count >= 4 {
			w.mu.Unlock()
			return nil
		}
		g.repeated = true
	}
	g.count++
	g.latest = ctx
	repeated := g.repeated
	w.mu.Unlock()
	if repeated {
		trace.Finish("dark_join", nil, nil)
	} else {
		trace.Finish("dark_track", nil, nil)
	}
	return &darkRequest{window: w, key: k, group: g}
}

func (d *darkRequest) release() {
	w := d.window
	w.mu.Lock()
	defer w.mu.Unlock()
	d.group.count--
	if d.group.count == 0 {
		delete(w.live, d.key)
	}
}

// Decide once the first flight times out. An older copy must not inject a
// SERVFAIL while the same transaction still has a live, later deadline.
// Only its last copy can consume the usual background refresh in foreground.
func (d *darkRequest) timeout(ctx context.Context, err error) (merge, wait bool) {
	if d == nil || err == nil || !resolver.DNSDeadline(err) || !d.window.active() {
		return
	}
	w, g := d.window, d.group
	w.mu.Lock()
	defer w.mu.Unlock()
	if !g.repeated || !w.active() {
		return
	}
	deadline, _ := g.latest.Deadline()
	if !g.sealed {
		if g.latest.Err() != nil || time.Until(deadline) < minDarkBudget {
			return
		}
		g.sealed = true
	}
	if ctx != g.latest {
		return true, false
	}
	return false, ctx.Err() == nil && time.Until(deadline) >= minDarkBudget
}
