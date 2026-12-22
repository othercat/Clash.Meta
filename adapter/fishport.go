package adapter

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/component/uplink"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/transport/socks5"
)

// Only the explicitly marked, pinned local SOCKS adapter is a Phantom route.
// Selectors and unrelated SOCKS servers must not inherit this scheduling policy.
func IsFishport(p C.Proxy) bool {
	return p != nil && p.Type() == C.Socks5 && p.ProxyInfo().Fishport
}

var (
	FishportQueued      = errors.New("Phantom probe queued")
	FishportRunning     = errors.New("Phantom probe running")
	ErrFishportTimeout  = errors.New("Phantom probe timed out")
	ErrFishportSwitch   = errors.New("Phantom route switch failed")
	ErrFishportUpstream = errors.New("Phantom upstream connection failed")
	ErrFishportRequest  = errors.New("Phantom probe request failed")
	ErrFishportBusy     = errors.New("Phantom probe queue full")
)

func fishportError(err error, satisfied bool) error {
	var ne net.Error
	switch {
	case err == nil && satisfied:
		return nil
	case errors.Is(err, socks5.ErrGeneralFailure):
		return ErrFishportSwitch
	case errors.Is(err, socks5.ErrConnectionRefused), errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return ErrFishportUpstream
	case errors.Is(err, socks5.ErrTTLExpired), errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return ErrFishportTimeout
	default:
		return ErrFishportRequest
	}
}

const (
	fishportQueueLimit  = 64
	FishportQueueBudget = (fishportQueueLimit + 1) * fishportAttempt
	fishportAttempt     = 80 * time.Second
)

type fishportKey struct {
	proxy       *Proxy
	url, status string
	unified     bool
}

type fishportCall struct {
	session  *ProbeSession
	link     *uplink.Policy
	key      fishportKey
	ctx      context.Context
	cancel   context.CancelFunc
	expected utils.IntRanges[uint16]
	queued   chan struct{}
	done     chan struct{}
	waiters  int
	delay    uint16
	err      error
}

type fishportQueue struct {
	mu    sync.Mutex
	calls []*fishportCall // first is reserved until the complete URL test returns
}

var fishportProbes fishportQueue

// Do not change routes on behalf of a profile that has already been replaced.
func CancelFishportProbes() {
	fishportProbes.reset()
}

func (q *fishportQueue) reset() {
	q.mu.Lock()
	defer q.mu.Unlock()
	for i, c := range q.calls {
		c.cancel()
		if i != 0 {
			c.err = context.Canceled
			close(c.done)
			q.calls[i] = nil
		}
	}
	if len(q.calls) > 1 {
		q.calls = q.calls[:1] // the running probe is released by the worker
	}
}

func (q *fishportQueue) test(ctx context.Context, p *Proxy, url string, expected utils.IntRanges[uint16]) (uint16, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	session := ProbeSessionFrom(ctx)
	if session.Stopped() {
		return 0, context.Canceled
	}
	key := fishportKey{p, url, expected.String(), UnifiedDelay.Load()}
	q.mu.Lock()
	var call *fishportCall
	for _, c := range q.calls {
		if c.key == key && c.ctx.Err() == nil && !c.session.Stopped() {
			if session == nil {
				c.session = nil
			} // a manual subscriber survives listener stop
			call = c
			break
		}
	}
	created := call == nil
	if created {
		if len(q.calls) >= fishportQueueLimit {
			q.mu.Unlock()
			return 0, ErrFishportBusy
		}
		shared, cancel := context.WithCancel(context.Background())
		call = &fishportCall{session: session, link: uplink.Current(), key: key, ctx: shared, cancel: cancel, expected: expected, done: make(chan struct{})}
		q.calls = append(q.calls, call)
		if len(q.calls) == 1 {
			go q.run()
		} else {
			call.queued = make(chan struct{})
		}
	}
	call.waiters++
	q.mu.Unlock()
	// The IPC writer can block. Never hold the queue lock while notifying it.
	if created && call.queued != nil {
		// Background subscribers may be dropped on a network transition.
		// Do not leave a queued indicator behind for a never-started test.
		if session == nil && UrlTestHook != nil {
			UrlTestHook(url, p.Name(), 0, FishportQueued)
		}
		close(call.queued)
	}

	select {
	case <-ctx.Done():
		q.mu.Lock()
		call.waiters--
		if call.waiters == 0 {
			call.cancel()
			// Drop a cancelled waiter immediately, even behind a slow switch.
			for i, c := range q.calls {
				if i > 0 && c == call {
					copy(q.calls[i:], q.calls[i+1:])
					q.calls[len(q.calls)-1] = nil
					q.calls = q.calls[:len(q.calls)-1]
					break
				}
			}
		}
		q.mu.Unlock()
		return 0, ctx.Err()
	case <-call.done:
		return call.delay, call.err
	}
}

func (q *fishportQueue) run() {
	for {
		q.mu.Lock()
		call := q.calls[0]
		q.mu.Unlock()
		k := call.key
		if call.queued != nil {
			<-call.queued
		}
		q.mu.Lock()
		// Do not carry a backlog of automatic route switches from Wi-Fi
		// onto cellular. A manual subscriber clears session and survives.
		if call.session.Stopped() || call.session != nil &&
			(call.link != uplink.Current() || call.link != nil && call.link.Paused()) {
			call.cancel()
		}
		q.mu.Unlock()
		if call.ctx.Err() == nil {
			if UrlTestHook != nil {
				UrlTestHook(k.url, k.proxy.Name(), 0, FishportRunning)
			}
			ctx, cancel := context.WithTimeout(outbound.WithFishportProbe(call.ctx), fishportAttempt)
			call.delay, call.err = k.proxy.urlTest(ctx, k.url, call.expected, true)
			cancel()
		} else {
			call.err = call.ctx.Err()
		}
		q.mu.Lock()
		q.calls[0] = nil
		q.calls = q.calls[1:]
		call.cancel()
		close(call.done)
		empty := len(q.calls) == 0
		q.mu.Unlock()
		if empty {
			return
		}
	}
}
