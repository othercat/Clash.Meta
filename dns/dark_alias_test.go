package dns

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/resolver"
	D "github.com/miekg/dns"
)

type darkClient struct {
	syntheticAnswer
	first, refresh chan struct{}
	calls          atomic.Int32
	result         int
}

func (c *darkClient) ExchangeContext(ctx context.Context, m *D.Msg) (*D.Msg, error) {
	if m.Question[0].Name == "www.apple.com." {
		return c.syntheticAnswer.ExchangeContext(ctx, m)
	}
	if c.calls.Add(1) == 1 {
		<-c.first
		return nil, context.DeadlineExceeded
	}
	<-c.refresh
	if c.result != 0 {
		return new(D.Msg).SetRcode(m, c.result), nil
	}
	a, e := c.syntheticAnswer.ExchangeContext(ctx, m)
	a.Answer = a.Answer[1:]
	return a, e
}

func darkSetup(t *testing.T, capture bool) (*darkClient, *Resolver, chan resolver.WakeDNSRecord) {
	t.Helper()
	old := learnAliases.Swap(true)
	service := resolver.DefaultService
	c := &darkClient{first: make(chan struct{}), refresh: make(chan struct{})}
	r := NewResolverFromClient(c)
	resolver.DefaultService = &Service{handler: withResolver(r, true)}
	rows := make(chan resolver.WakeDNSRecord, 128)
	if capture {
		resolver.SetWakeDNSHook(func(e resolver.WakeDNSRecord) { rows <- e })
	}
	SetAliasSleep(true)
	t.Cleanup(func() {
		SetAliasSleep(false)
		resolver.SetWakeDNSHook(nil)
		learnAliases.Store(old)
		resolver.DefaultService = service
	})
	if queryAlias(context.Background(), "www.apple.com.") != 0 {
		t.Fatal("parent")
	}
	return c, r, rows
}

var src = netip.MustParseAddrPort("192.0.2.1:1034")
var dst = netip.MustParseAddrPort("192.0.2.2:53")

func darkUDP(ctx context.Context, m *D.Msg, from, to netip.AddrPort) int {
	wire, _ := m.Pack()
	packet, report, err := resolver.RelayTunDatagram(ctx, wire, make([]byte, 2048), from, to)
	if errors.Is(err, resolver.ErrTunRetransmission) && len(packet) == 0 {
		return -2
	}
	var answer D.Msg
	if err != nil || answer.Unpack(packet) != nil || answer.Id != m.Id || answer.Question[0] != m.Question[0] {
		return -1
	}
	report.Written(nil)
	if answer.Rcode == 0 && len(answer.Answer) == 0 {
		return -3
	}
	return answer.Rcode
}
func darkAwait(t *testing.T, ok func() bool) {
	t.Helper()
	until := time.Now().Add(2 * time.Second)
	for !ok() {
		if time.Now().After(until) {
			t.Fatal("missing event")
		}
		time.Sleep(time.Millisecond)
	}
}
func darkSize() (groups, n int) {
	w := darkAliases.Load()
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, g := range w.live {
		n += g.count
	}
	return len(w.live), n
}

func TestWakeDarkUDP(t *testing.T) {
	for _, tc := range []struct {
		name         string
		capture      bool
		result       int
		expire, stop bool
		want         int
	}{
		{"repeated", true, 0, false, false, 0},
		{"capture_off", false, 0, false, false, 0},
		{"negative", true, D.RcodeNameError, false, false, D.RcodeNameError},
		{"refused", true, D.RcodeRefused, false, false, D.RcodeServerFailure},
		{"budget", true, 0, true, false, D.RcodeServerFailure},
		{"full_wake", true, 0, false, true, D.RcodeServerFailure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _, rows := darkSetup(t, tc.capture)
			c.result = tc.result
			m := new(D.Msg).SetQuestion("private.invalid.", D.TypeA)
			send := func(delay time.Duration, n int) <-chan int {
				ctx, cancel := context.WithTimeout(context.Background(), delay)
				t.Cleanup(cancel)
				done := make(chan int, 1)
				go func() { done <- darkUDP(ctx, m.Copy(), src, dst) }()
				darkAwait(t, func() bool { _, v := darkSize(); return v == n })
				return done
			}
			// Like the observed three-packet series, expire the first caller
			// just before its upstream timeout. The last caller still has time.
			a := send(210*time.Millisecond, 1)
			b := send(450*time.Millisecond, 2)
			end := 1500 * time.Millisecond
			if tc.expire {
				end = 600 * time.Millisecond
			}
			last := send(end, 3)
			if <-a != -2 {
				t.Fatal("first copy wrote SERVFAIL")
			}
			close(c.first)
			if <-b != -2 {
				t.Fatal("middle copy wrote SERVFAIL")
			}
			darkAwait(t, func() bool { return c.calls.Load() == 2 })
			if tc.stop {
				SetAliasSleep(false)
			}
			if !tc.stop && !tc.expire {
				close(c.refresh)
			}
			if got := <-last; got != tc.want {
				t.Fatalf("reply %d", got)
			}
			if tc.stop || tc.expire {
				close(c.refresh)
			}
			if tc.result == 0 && !tc.stop && !tc.expire && queryAlias(context.Background(), m.Question[0].Name) != 0 {
				t.Fatal("cache")
			}
			if !tc.stop {
				if groups, _ := darkSize(); groups != 0 {
					t.Fatal("retained")
				}
			}
			if c.calls.Load() != 2 {
				t.Fatal("extra upstream")
			}
			if tc.capture {
				steps := map[string]int{}
				for len(rows) > 0 {
					e := <-rows
					if e.Target == "apple_alias" {
						steps[e.Step]++
					}
				}
				if steps["dark_track"] != 1 || steps["dark_join"] != 2 || steps["dark_merged"] != 2 || steps["dark_wait"] != 1 || steps["dark_done"]+steps["dark_stop"]+steps["dark_budget"] != 1 {
					t.Fatal(steps)
				}
			}
		})
	}
}

func TestWakeDarkSeparateTransactions(t *testing.T) {
	c, _, _ := darkSetup(t, false)
	m := new(D.Msg).SetQuestion("private.invalid.", D.TypeA)
	otherID := m.Copy()
	otherID.Id++
	differentWire := m.Copy()
	differentWire.RecursionDesired = false
	otherAddr := netip.MustParseAddrPort("192.0.2.3:53")
	otherPort := netip.MustParseAddrPort("192.0.2.1:1035")
	replies := make(chan int, 5)
	for i, k := range []struct {
		msg      *D.Msg
		from, to netip.AddrPort
	}{{m, src, dst}, {otherID, src, dst}, {differentWire, src, dst}, {m, src, otherAddr}, {m, otherPort, dst}} {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		t.Cleanup(cancel)
		go func() { replies <- darkUDP(ctx, k.msg.Copy(), k.from, k.to) }()
		darkAwait(t, func() bool { n, _ := darkSize(); return n == i+1 })
	}
	close(c.first)
	for i := 0; i < 5; i++ {
		if <-replies != D.RcodeServerFailure {
			t.Fatal("independent datagram suppressed")
		}
	}
	close(c.refresh)
}

func TestWakeDarkBudgetAndLifecycle(t *testing.T) {
	w := &darkAliasWindow{until: time.Now().Unix() + 600, done: make(chan struct{})}
	darkAliases.Store(w)
	defer SetAliasSleep(false)
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	d := &darkRequest{window: w, group: &darkExchange{latest: ctx, repeated: true}}
	if a, b := d.timeout(context.Background(), context.DeadlineExceeded); a || b {
		t.Fatal("insufficient budget")
	}
	later, stop := context.WithTimeout(context.Background(), 2*time.Second)
	defer stop()
	d.group.latest = later
	for _, err := range []error{nil, context.Canceled, resolver.ErrUpstreamRefused, resolver.ErrUpstreamServfail, errors.New("other")} {
		if a, b := d.timeout(ctx, err); a || b {
			t.Fatal("non-timeout")
		}
	}
	if a, b := d.timeout(ctx, os.ErrDeadlineExceeded); !a || b {
		t.Fatal("transport deadline")
	}
	SetAliasSleep(true)
	if a, b := d.timeout(ctx, context.DeadlineExceeded); a || b {
		t.Fatal("wrong generation")
	}
}
