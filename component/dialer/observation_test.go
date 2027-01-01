package dialer

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestWakeSocketTrace(t *testing.T) {
	var o SocketObservation
	ctx := o.Context(context.Background())
	unavailable := errors.New("no link")
	fail := func() (net.Conn, error) { return nil, unavailable }
	ip := netip.MustParseAddr("192.0.2.1")
	if _, err := connectSocket(ctx, "tcp4", "", ip, fail); err != unavailable || o.Snapshot().Result != "failed" {
		t.Fatal("error or diagnostic lost")
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	conn, err := connectSocket(ctx, "tcp", "", netip.MustParseAddr("127.0.0.1"), func() (net.Conn, error) { return a, nil })
	if conn != a || err != nil {
		t.Fatal("connection changed")
	}
	f := ObserveHandshake(ctx)
	time.Sleep(time.Millisecond)
	f()
	connectSocket(ctx, "tcp", "", ip, fail)
	s := o.Snapshot()
	if s.Count != 3 || s.Result != "connected" || s.Kind != "loopback" || s.Connected.IsZero() || s.Handshake <= 0 || !s.HandshakeSeen {
		t.Fatal(s)
	}
	if ObserveHandshake(context.Background()) != nil {
		t.Fatal("tracing without opt-in")
	}
}
