package dialer

import (
	"container/list"
	"context"
	"hash/maphash"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/component/uplink"
)

const maxWakeDials = 8

// The host owns the lifetime of one physical link transition. No observer,
// timer or network probe is installed by the dialer.
type WakeWindow struct {
	seed    maphash.Seed
	mu      sync.Mutex
	ctx     context.Context
	cancel  context.CancelFunc
	iface   string
	pending list.List
}

var watching atomic.Pointer[WakeWindow]

func NewWakeWindow() *WakeWindow {
	ctx, cancel := context.WithCancel(context.Background())
	return &WakeWindow{ctx: ctx, cancel: cancel, seed: maphash.MakeSeed()}
}

// Arm only after observing an inactive physical default interface.
func (w *WakeWindow) Arm(iface string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if iface != "" && w.iface == "" && w.ctx.Err() == nil {
		w.iface = iface
		watching.CompareAndSwap(nil, w)
	}
}

func (w *WakeWindow) Stop() {
	w.mu.Lock()
	defer w.mu.Unlock()
	watching.CompareAndSwap(w, nil)
	w.cancel()
}

// Newest requests first. Race a single pending IP per request, and never
// duplicate the same physical endpoint twice in a wake burst.
func (w *WakeWindow) Recover() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !watching.CompareAndSwap(w, nil) || w.ctx.Err() != nil || uplink.Current() != nil {
		return
	}
	used := make(map[string]bool)
	for e := w.pending.Front(); e != nil && len(used) < maxWakeDials; e = e.Next() {
		s := e.Value.(*wakeSocket)
		r := s.r
		until, ok := r.ctx.Deadline()
		if !ok || time.Until(until) < 250*time.Millisecond || r.ctx.Err() != nil || r.connected || !r.granted.IsZero() || used[s.address] {
			continue
		}
		used[s.address] = true
		r.granted = time.Now()
		if o, _ := r.ctx.Value(socketKey{}).(*SocketObservation); o != nil {
			r.detail = &redialTrace{done: make(chan struct{}), sample: RedialDetail{Peer: w.peer(s.address)}}
		}
		go r.deliver(true, s.dial)
	}
}

type wakeKey struct{}
type wakeTicket struct {
	w       *WakeWindow
	claimed atomic.Bool
}

// WithWakeRetry is issued by the TCP tunnel for its first adapter call only.
// A nested dial, an outer retry or a DNS/address fan-out gets no new ticket.
func WithWakeRetry(ctx context.Context) context.Context {
	w := watching.Load()
	if w == nil || uplink.Current() != nil || uplink.IsBackground(ctx) {
		return ctx
	}
	return context.WithValue(ctx, wakeKey{}, &wakeTicket{w: w})
}

type socketDial func(context.Context) (net.Conn, error)
type wakeSocket struct {
	r       *wakeRace
	address string
	dial    socketDial
}
type wakeResult struct {
	conn  net.Conn
	err   error
	fresh bool
}
type wakeRace struct {
	parent  context.Context
	detail  *redialTrace
	w       *WakeWindow
	ctx     context.Context
	results chan wakeResult
	// Protected by w.mu.
	connected bool
	granted   time.Time
}

func takeWakeTicket(ctx context.Context, network string, opt option) *WakeWindow {
	w := watching.Load()
	if w == nil || (network != "tcp" && network != "tcp4") || opt.tfo || opt.mpTcp || opt.netDialer != nil || DefaultSocketHook != nil || opt.prefer == 6 || uplink.Current() != nil {
		return nil
	}
	t, _ := ctx.Value(wakeKey{}).(*wakeTicket)
	if t == nil || t.w != w || !t.claimed.CompareAndSwap(false, true) {
		return nil
	}
	return w
}

// This boundary is below resolution and interface binding and above net.Dialer.
// Never invoke an adapter, handshake or payload writer a second time.
func (r *wakeRace) watch(iface, address string, ip netip.Addr, dial socketDial) (net.Conn, error) {
	w := r.w
	var entry *list.Element
	if iface == w.iface && ip.Is4() && ip.IsGlobalUnicast() && !ip.IsPrivate() {
		w.mu.Lock()
		if watching.Load() == w && !r.connected && r.ctx.Err() == nil {
			entry = w.pending.PushFront(&wakeSocket{r, address, dial})
		}
		w.mu.Unlock()
	}
	c, err := dial(r.ctx)
	w.mu.Lock()
	if entry != nil {
		w.pending.Remove(entry)
	}
	if err == nil {
		r.connected = true
	}
	w.mu.Unlock()
	return c, err
}

func (r *wakeRace) deliver(fresh bool, dial socketDial) {
	ctx := r.ctx
	var skip string
	if fresh {
		limited, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		stop := context.AfterFunc(r.w.ctx, cancel)
		defer stop()
		ctx = limited
		r.w.mu.Lock()
		settled := r.connected
		r.w.mu.Unlock()
		switch {
		case settled:
			skip = "settled"
		case r.w.ctx.Err() != nil:
			skip = "window"
		case uplink.Current() != nil:
			skip = "policy"
		}
		if skip != "" {
			cancel()
		}
	}
	var conn net.Conn
	err := ctx.Err()
	if err == nil {
		var start time.Time
		if fresh && r.detail != nil {
			start = time.Now()
		}
		conn, err = dial(ctx)
		if fresh && r.detail != nil {
			r.observeFresh(ctx, start, err, skip)
		}
		if err == nil && ctx.Err() != nil {
			_ = conn.Close()
			conn, err = nil, ctx.Err()
		}
	} else if fresh && r.detail != nil {
		r.observeFresh(ctx, time.Time{}, err, skip)
	}
	select {
	case r.results <- wakeResult{conn, err, fresh}:
	case <-r.ctx.Done():
		if conn != nil {
			_ = conn.Close()
		}
	}
}

// The original full address race remains a single competitor. Cancel every
// losing socket as soon as the winner is handed back to the adapter.
func (r *wakeRace) run(parent context.Context, original socketDial) (net.Conn, error) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	r.parent = parent
	r.ctx = ctx
	r.results = make(chan wakeResult)
	go r.deliver(false, original)
	var originalErr error
	for n := 1; ; n++ {
		select {
		case <-ctx.Done():
			r.record("failed", nil)
			return nil, ctx.Err()
		case res := <-r.results:
			if res.err == nil {
				if ctx.Err() != nil {
					_ = res.conn.Close()
					r.record("failed", nil)
					return nil, ctx.Err()
				}
				if res.fresh {
					r.record("won", res.conn)
				} else {
					r.record("original", res.conn)
				}
				return res.conn, nil
			}
			if !res.fresh {
				originalErr = res.err
			}
			if n == 2 || r.grantTime().IsZero() {
				r.record("failed", nil)
				return nil, originalErr
			}
		}
	}
}

func (r *wakeRace) grantTime() time.Time {
	r.w.mu.Lock()
	defer r.w.mu.Unlock()
	return r.granted
}

func (r *wakeRace) record(outcome string, winner net.Conn) {
	o, _ := r.ctx.Value(socketKey{}).(*SocketObservation)
	if o == nil {
		return
	}
	granted := r.grantTime()
	var peer uint32
	if winner != nil {
		if addr, ok := winner.RemoteAddr().(*net.TCPAddr); ok {
			peer = r.w.peer(addr.String())
		}
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.timing.WinnerPeer = peer
	if !granted.IsZero() {
		o.timing.detail = r.detail
		o.timing.RedialStart = granted
		o.timing.RedialDecision = time.Since(granted)
		o.timing.Redial = outcome
	}
}
