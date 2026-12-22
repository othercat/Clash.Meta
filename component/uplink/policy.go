// Package uplink applies an opt-in budget to a confirmed cellular egress.
// The desktop host owns detection. A nil policy leaves other platforms and
// unmetered links on the original path.
package uplink

import (
	"container/list"
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/log"
)

const (
	maxDials      = 8
	maxStarts     = 24
	maxTestDials  = 2
	maxTestStarts = 6
	probeSpacing  = 2 * time.Second
	pauseDuration = time.Minute
)

var current atomic.Pointer[Policy]

func Current() *Policy { return current.Load() }

// SetCellular is serialized by the host. Do not refill the budget or forget
// congestion on duplicate notifications for the same physical interface.
func SetCellular(name string) {
	old := Current()
	if old == nil && name == "" || old != nil && old.name == name {
		return
	}
	var p *Policy
	if name != "" {
		p = &Policy{name: name, retired: make(chan struct{}), automatic: make(chan struct{}, 1)}
	}
	current.Store(p)
	if old != nil {
		close(old.retired)
	}
}

type Policy struct {
	name      string
	retired   chan struct{}
	automatic chan struct{}

	mu                     sync.Mutex
	waiters                [3]list.List
	all, tests             window
	nextProbe, pausedUntil time.Time
	samples                [10]sample
	sockets                socketMonitor
}

type class int

const (
	traffic class = iota
	manual
	background
)

type classKey struct{}

func IsBackground(ctx context.Context) bool { return ctx.Value(classKey{}) == background }

// Deferred handshakes have their own deadline but keep probe priority.
func Detached(parent context.Context) context.Context {
	if k, ok := parent.Value(classKey{}).(class); ok {
		return context.WithValue(context.Background(), classKey{}, k)
	}
	return context.Background()
}

func WithProbe(ctx context.Context, automatic bool) context.Context {
	kind := manual
	if automatic {
		kind = background
	}
	return context.WithValue(ctx, classKey{}, kind)
}

func ForTCP(network, iface string, ip netip.Addr) *Policy {
	p := Current()
	if p == nil || iface != "" && p.name != iface ||
		(network != "tcp" && network != "tcp4" && network != "tcp6") {
		return nil
	}
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return nil
	}
	return p
}

// Keep a true sliding second, including failed starts. Only connection setup
// takes a slot. Transferring data and the lifetime of the socket never do.
type window struct {
	active int
	starts []time.Time
}

func (w *window) delay(now time.Time, parallel, rate int) time.Duration {
	if w.active >= parallel {
		return -1
	}
	for len(w.starts) > 0 && now.Sub(w.starts[0]) >= time.Second {
		w.starts = w.starts[1:]
	}
	if len(w.starts) >= rate {
		return time.Second - now.Sub(w.starts[0])
	}
	return 0
}

func (w *window) start(now time.Time) {
	w.active++
	w.starts = append(w.starts, now)
}

// Only the first waiter of the highest-priority class sets a rate timer.
// Wake one waiter on release rather than polling or waking the entire queue.
func (p *Policy) first() *list.Element {
	for i := range p.waiters {
		if e := p.waiters[i].Front(); e != nil {
			return e
		}
	}
	return nil
}

func (p *Policy) wake() {
	if e := p.first(); e != nil {
		select {
		case e.Value.(chan struct{}) <- struct{}{}:
		default:
		}
	}
}

func (p *Policy) acquire(ctx context.Context, k class) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	wake := make(chan struct{}, 1)
	q := &p.waiters[k]
	e := q.PushBack(wake)
	defer func() { q.Remove(e); p.wake() }()
	for {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		if p != Current() {
			return false, nil
		}
		now := time.Now()
		if k == background && now.Before(p.pausedUntil) {
			return false, context.Canceled
		}
		var timer *time.Timer
		var tick <-chan time.Time
		if p.first() == e {
			d := p.all.delay(now, maxDials, maxStarts)
			if k != traffic && d == 0 {
				d = p.tests.delay(now, maxTestDials, maxTestStarts)
			}
			if d == 0 {
				p.all.start(now)
				if k != traffic {
					p.tests.start(now)
				}
				return true, nil
			}
			if d > 0 {
				timer = time.NewTimer(d)
				tick = timer.C
			}
		}
		p.mu.Unlock()
		select {
		case <-wake:
		case <-tick:
		case <-ctx.Done():
		case <-p.retired:
		}
		if timer != nil {
			timer.Stop()
		}
		p.mu.Lock()
	}
}

func (p *Policy) release(k class) {
	p.mu.Lock()
	p.all.active--
	if k != traffic {
		p.tests.active--
	}
	p.wake()
	p.mu.Unlock()
}

// Dial wraps a single physical attempt, after DNS expansion and interface
// selection. A network transition releases all pending waiters immediately.
func (p *Policy) Dial(ctx context.Context, dial func() (net.Conn, error)) (net.Conn, error) {
	k, _ := ctx.Value(classKey{}).(class)
	held, err := p.acquire(ctx, k)
	if err != nil {
		return nil, err
	}
	if !held {
		if k == background {
			return nil, context.Canceled
		}
		if next := Current(); next != nil {
			return next.Dial(ctx, dial)
		}
		return dial()
	}
	defer p.release(k)
	c, err := dial()
	if err == nil && p == Current() {
		c = p.track(c)
	}
	return c, err
}

func (p *Policy) Paused() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return time.Now().Before(p.pausedUntil)
}

// BeginProbe runs before taking either the ordinary or Phantom queue slot.
// A busy uplink may skip a scheduled check without inventing a timeout.
func (p *Policy) BeginProbe(ctx context.Context) (func(), error) {
	select {
	case p.automatic <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-p.retired:
		return nil, context.Canceled
	}
	release := func() { <-p.automatic }
	for {
		p.mu.Lock()
		now := time.Now()
		if ctx.Err() != nil || p != Current() || now.Before(p.pausedUntil) ||
			p.waiters[traffic].Len() != 0 || p.all.active >= maxDials-maxTestDials {
			p.mu.Unlock()
			release()
			return nil, context.Canceled
		}
		wait := p.nextProbe.Sub(now)
		if wait <= 0 {
			p.nextProbe = now.Add(probeSpacing)
			p.mu.Unlock()
			return release, nil
		}
		p.mu.Unlock()
		timer := time.NewTimer(wait)
		select {
		case <-timer.C:
		case <-p.retired:
		case <-ctx.Done():
		}
		timer.Stop()
	}
}

type sample struct {
	second        int64
	sent, retrans uint64
}

// Measure packet deltas, never timeouts or TLS errors. Require both enough
// retransmissions and a high fraction to ignore isolated losses on large flows.
func (p *Policy) record(now time.Time, sent, retrans uint64) {
	if p != Current() || sent == 0 && retrans == 0 {
		return
	}
	p.mu.Lock()
	sec := now.Unix()
	b := &p.samples[sec%int64(len(p.samples))]
	if b.second != sec {
		*b = sample{second: sec}
	}
	b.sent += sent
	b.retrans += retrans
	var total, retries uint64
	for _, s := range p.samples {
		if sec >= s.second && sec-s.second < int64(len(p.samples)) {
			total += s.sent
			retries += s.retrans
		}
	}
	notify := false
	if retries >= 12 && retries*5 >= total {
		notify = !now.Before(p.pausedUntil)
		p.pausedUntil = now.Add(pauseDuration)
		p.samples = [10]sample{}
		p.wake()
	}
	p.mu.Unlock()
	if notify {
		log.Warnln("[Uplink] %s TCP retransmissions %d/%d in 10s, pausing automatic probes for %s", p.name, retries, total, pauseDuration)
	}
}
