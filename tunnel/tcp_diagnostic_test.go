package tunnel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	R "github.com/metacubex/mihomo/rules/common"
)

type diagnosticResolver struct{ resolver.Resolver }

func (diagnosticResolver) Invalid() bool { return true }
func (diagnosticResolver) LookupIPv4(ctx context.Context, _ string) ([]netip.Addr, error) {
	if o := resolver.Observation(ctx); o != nil {
		o.Begin()
		defer o.End(true, false)
	}
	return nil, context.DeadlineExceeded
}

type diagnosticConn struct {
	N.ExtendedConn
	C.Connection
}

func (diagnosticConn) Chains() C.Chain           { return C.Chain{"private-test-exit"} }
func (diagnosticConn) ProviderChains() C.Chain   { return nil }
func (diagnosticConn) RemoteDestination() string { return "" }

type diagnosticProxy struct {
	C.Proxy
	conn net.Conn
}

func (*diagnosticProxy) Name() string                     { return "private-test-route" }
func (*diagnosticProxy) Type() C.AdapterType              { return C.Direct }
func (*diagnosticProxy) Unwrap(*C.Metadata, bool) C.Proxy { return nil }
func (p *diagnosticProxy) DialContext(ctx context.Context, _ *C.Metadata) (C.Conn, error) {
	if o := resolver.Observation(ctx); o != nil {
		o.Begin()
		defer o.End(false, false)
	}
	return diagnosticConn{ExtendedConn: N.NewExtendedConn(p.conn)}, nil
}

// Use in-memory pipes to exercise the actual rule matcher, dialer, tracker and
// relay. A DNS failure must remain visible even when the domain rule succeeds.
func TestTCPDiagnosticRelay(t *testing.T) {
	oldStatus, oldRules, oldProxies := status.Load(), rules, proxies
	oldDNS, oldV6 := resolver.DefaultResolver, resolver.DisableIPv6
	defer func() {
		status.Store(oldStatus)
		rules, proxies = oldRules, oldProxies
		resolver.DefaultResolver, resolver.DisableIPv6 = oldDNS, oldV6
		SetTCPDiagnosticHook(nil)
	}()
	resolver.DefaultResolver, resolver.DisableIPv6 = diagnosticResolver{}, true
	ipRule, err := R.NewIPCIDR("192.0.2.0/24", "unused")
	if err != nil {
		t.Fatal(err)
	}
	rules = []C.Rule{ipRule, R.NewDomain("private-test.example", "selected")}
	client, in := net.Pipe()
	out, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	for _, c := range []net.Conn{client, server} {
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	}
	proxies = map[string]C.Proxy{"selected": &diagnosticProxy{conn: out}}
	got := make(chan TCPDiagnostic, 3)
	SetTCPDiagnosticHook(func(d TCPDiagnostic) { got <- d })
	OnRunning()
	done := make(chan struct{})
	go func() {
		defer close(done)
		Tunnel.HandleTCPConn(in, &C.Metadata{Host: "private-test.example", DstPort: 443, NetWork: C.TCP, Type: C.INNER})
	}()
	go func() {
		b := make([]byte, 4)
		if _, err := io.ReadFull(server, b); err == nil && string(b) == "ping" {
			_, _ = server.Write([]byte("pong"))
		}
		server.Close()
	}()
	if _, err = client.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 4)
	if _, err = io.ReadFull(client, b); err != nil || string(b) != "pong" {
		t.Fatalf("relay: %q %v", b, err)
	}
	client.Close()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("relay blocked")
	}
	if len(got) != 1 {
		t.Fatalf("got %d events", len(got))
	}
	d := <-got
	if d.Outcome != "reply" || d.Request == "" || d.Rule != "Domain" || d.Attempts != 1 ||
		d.ResolveResult != "timeout" || d.Cache != "hit" || d.DialCache != "miss" || d.FirstReply < 0 ||
		d.Preprocess+d.Match+d.Resolve+d.Dial+d.RetryWait > d.Setup || d.Total < d.Setup {
		t.Fatalf("inconsistent diagnostic: %+v", d)
	}
	if strings.Contains(fmt.Sprint(d), "private-test") {
		t.Fatal("raw target or route escaped")
	}
}

func TestTCPDiagnosticLifecycle(t *testing.T) {
	SetTCPDiagnosticHook(nil)
	if startTCPTrace() != nil {
		t.Fatal("disabled capture has trace")
	}
	var events []TCPDiagnostic
	report := func(d TCPDiagnostic) { events = append(events, d) }
	SetTCPDiagnosticHook(report)
	defer SetTCPDiagnosticHook(nil)
	prior := startTCPTrace()
	SetTCPDiagnosticHook(report)
	prior.finish("dial_failed", context.DeadlineExceeded)
	if len(events) != 0 {
		t.Fatal("stale session delivered")
	}
	for _, tc := range []struct {
		err  error
		want string
	}{
		{context.DeadlineExceeded, "timeout"}, {context.Canceled, "canceled"},
		{fmt.Errorf("private-test: %w", syscall.ECONNREFUSED), "refused"},
		{io.EOF, "eof"}, {syscall.ECONNRESET, "reset"}, {errors.New("private-test"), "other"},
	} {
		d := startTCPTrace()
		d.finish("dial_failed", tc.err)
		d.finish("no_reply", nil)
		s := events[len(events)-1]
		if s.Failure != tc.want || s.Outcome != "dial_failed" {
			t.Fatalf("failure: %+v", s)
		}
	}
	for _, tc := range []struct {
		early bool
		want  string
	}{{true, "no_reply"}, {false, "no_payload"}} {
		d := startTCPTrace()
		d.relay("12345678", nil, tc.early)
		d.finish("no_reply", nil)
		if events[len(events)-1].Outcome != tc.want {
			t.Fatal(tc.want)
		}
	}
	d := startTCPTrace()
	d.relay("12345678", C.Chain{"REJECT"}, false)
	if events[len(events)-1].Outcome != "rejected" {
		t.Fatal("policy rejection misclassified")
	}
}

func TestTCPDiagnosticConcurrentPayload(t *testing.T) {
	var count int
	SetTCPDiagnosticHook(func(d TCPDiagnostic) { count++ })
	defer SetTCPDiagnosticHook(nil)
	for i := 0; i < 100; i++ {
		d := startTCPTrace()
		d.relay("12345678", nil, false)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); d.payload(true) }()
		go func() { defer wg.Done(); d.payload(false) }()
		wg.Wait()
		d.finish("no_reply", nil)
	}
	if count != 100 {
		t.Fatal(count)
	}
}
