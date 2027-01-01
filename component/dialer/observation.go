package dialer

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/component/uplink"
)

// SocketTiming describes the first successful lower-level connection, or
// the last failure observed before the adapter returned. Races overlap.
type SocketTiming struct {
	Fresh                    RedialDetail
	WinnerPeer               uint32
	detail                   *redialTrace
	Redial                   string
	RedialStart              time.Time
	RedialDecision           time.Duration
	Count                    int
	Kind                     string
	Started, Connected       time.Time
	Wait, Connect, Handshake time.Duration
	Result                   string
	HandshakeSeen            bool
}

type SocketObservation struct {
	mu     sync.Mutex
	timing SocketTiming
}

type socketKey struct{}

func (o *SocketObservation) Context(ctx context.Context) context.Context {
	return context.WithValue(ctx, socketKey{}, o)
}

func (o *SocketObservation) Snapshot() SocketTiming {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.timing
}

func ObserveHandshake(ctx context.Context) func() {
	o, _ := ctx.Value(socketKey{}).(*SocketObservation)
	if o == nil {
		return nil
	}
	start := time.Now()
	return func() {
		elapsed := time.Since(start)
		o.mu.Lock()
		o.timing.HandshakeSeen = true
		o.timing.Handshake += elapsed
		o.mu.Unlock()
	}
}

func connectSocket(ctx context.Context, network, iface string, dest netip.Addr, dial func() (net.Conn, error)) (net.Conn, error) {
	p := uplink.ForTCP(network, iface, dest)
	o, _ := ctx.Value(socketKey{}).(*SocketObservation)
	if o == nil || !strings.HasPrefix(network, "tcp") {
		if p != nil {
			return p.Dial(ctx, dial)
		}
		return dial()
	}
	queued := time.Now()
	var started time.Time
	var c net.Conn
	var err error
	if p == nil {
		started = queued
		c, err = dial()
	} else {
		c, err = p.Dial(ctx, func() (net.Conn, error) {
			started = time.Now()
			return dial()
		})
	}
	end := time.Now()
	o.mu.Lock()
	defer o.mu.Unlock()
	t := &o.timing
	t.Count++
	if !t.Connected.IsZero() {
		return c, err
	}
	switch ip := dest.Unmap(); {
	case ip.IsLoopback():
		t.Kind = "loopback"
	case ip.IsGlobalUnicast() && !ip.IsPrivate():
		t.Kind = "external"
	default:
		t.Kind = "local"
	}
	if started.IsZero() {
		t.Started = time.Time{}
		t.Wait = end.Sub(queued)
		t.Connect = 0
		t.Result = "queued"
	} else {
		t.Started = started
		t.Wait = started.Sub(queued)
		t.Connect = end.Sub(started)
		t.Result = "failed"
		if err == nil {
			t.Connected = end
			t.Result = "connected"
		}
	}
	return c, err
}
