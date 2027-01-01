package dns

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/resolver"
	D "github.com/miekg/dns"
)

type aliasClient struct {
	syntheticAnswer
	calls    atomic.Int32
	first    chan struct{}
	fail     error
	negative int
}

func (c *aliasClient) ExchangeContext(ctx context.Context, m *D.Msg) (*D.Msg, error) {
	if m.Question[0].Name == "www.apple.com." {
		return c.syntheticAnswer.ExchangeContext(ctx, m)
	}
	if c.calls.Add(1) == 1 {
		close(c.first)
		if c.fail != nil {
			return nil, c.fail
		}
		return new(D.Msg).SetRcode(m, c.negative), nil
	}
	reply, err := c.syntheticAnswer.ExchangeContext(ctx, m)
	reply.Answer = reply.Answer[1:]
	return reply, err
}

func newWakeTest(t *testing.T) (*Resolver, *AliasWindow, *aliasClient) {
	t.Helper()
	old := learnAliases.Swap(true)
	oldService := resolver.DefaultService
	c := &aliasClient{first: make(chan struct{}), fail: syscall.EHOSTUNREACH}
	r := NewResolverFromClient(c)
	resolver.DefaultService = &Service{handler: withResolver(r, true)}
	w := NewAliasWindow()
	t.Cleanup(func() {
		w.Stop()
		resolver.DefaultService = oldService
		learnAliases.Store(old)
		resolver.SetWakeDNSHook(nil)
	})
	return r, w, c
}

func queryAlias(ctx context.Context, name string) int {
	q := new(D.Msg).SetQuestion(name, D.TypeA)
	packet, _ := q.Pack()
	out, report, err := resolver.RelayTunDNSPacket(ctx, packet, make([]byte, 2048))
	if err != nil {
		return -1
	}
	report.Written(nil)
	var reply D.Msg
	if reply.Unpack(out) != nil || reply.Id != q.Id {
		return -1
	}
	if reply.Rcode == D.RcodeSuccess && len(reply.Answer) == 0 {
		return -2
	}
	return reply.Rcode
}

func TestWakeAliasRelay(t *testing.T) {
	for _, capture := range []bool{false, true} {
		t.Run(fmt.Sprint(capture), func(t *testing.T) {
			_, w, c := newWakeTest(t)
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			rows := make(chan resolver.WakeDNSRecord, 48)
			if capture {
				resolver.SetWakeDNSHook(func(row resolver.WakeDNSRecord) { rows <- row })
			}
			if queryAlias(ctx, "www.apple.com.") != 0 {
				t.Fatal("parent")
			}
			w.Arm()
			result := make(chan int, 1)
			go func() { result <- queryAlias(ctx, "private.invalid.") }()
			<-c.first
			select {
			case <-result:
				t.Fatal("early failure")
			case <-time.After(20 * time.Millisecond):
			}
			if c.calls.Load() != 1 {
				t.Fatal("issued retry before recovery")
			}
			w.Recover()
			if <-result != 0 || queryAlias(ctx, "private.invalid.") != 0 || c.calls.Load() != 2 {
				t.Fatal("recovery/cache")
			}
			if capture {
				steps := map[string]int{}
				for len(rows) > 0 {
					v := <-rows
					if v.Target == "apple_alias" {
						steps[v.Step]++
					}
				}
				if steps["retry"] != 1 || steps["retry_done"] != 1 || steps["sent"] != 2 || steps["upstream"] != 2 {
					t.Fatal(steps)
				}
			}
		})
	}
}
func TestWakeAliasFinalAndDeadline(t *testing.T) {
	for _, tc := range []struct {
		name        string
		fail        error
		rcode, want int
	}{
		{"nxdomain", nil, D.RcodeNameError, D.RcodeNameError}, {"nodata", nil, D.RcodeSuccess, -2}, {"refused", nil, D.RcodeRefused, D.RcodeServerFailure}, {"unknown", errors.New("private.invalid"), 0, D.RcodeServerFailure}, {"canceled", context.Canceled, 0, D.RcodeServerFailure}, {"budget", syscall.ENETDOWN, 0, D.RcodeServerFailure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, w, c := newWakeTest(t)
			c.fail = tc.fail
			c.negative = tc.rcode
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if queryAlias(ctx, "www.apple.com.") != 0 {
				t.Fatal("parent")
			}
			w.Arm()
			if tc.name == "budget" {
				var stop context.CancelFunc
				ctx, stop = context.WithTimeout(ctx, 80*time.Millisecond)
				defer stop()
			}
			start := time.Now()
			if got := queryAlias(ctx, "private.invalid."); got != tc.want || c.calls.Load() != 1 || time.Since(start) > 250*time.Millisecond {
				t.Fatalf("unexpected retry %d %d", got, c.calls.Load())
			}
		})
	}
}
func TestWakeAliasCoalescesAndCaps(t *testing.T) {
	r, w, c := newWakeTest(t)
	c.fail = nil
	c.negative = D.RcodeNameError
	c.calls.Store(1)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	w.Arm()
	before := time.Now()
	w.Recover()
	run := func(i int) bool {
		q := new(D.Msg).SetQuestion(fmt.Sprintf("alias%d.invalid.", i), D.TypeA)
		msg, err := r.retryAlias(ctx, q, &aliasAttempt{start: before}, syscall.ENETDOWN, nil)
		return err == nil && msg != nil && msg.Id == q.Id
	}
	ch := make(chan bool, 10)
	for i := 0; i < 10; i++ {
		go func() { ch <- run(0) }()
	}
	for i := 0; i < 10; i++ {
		if !<-ch {
			t.Fatal("shared result")
		}
	}
	if c.calls.Load() != 2 {
		t.Fatal("duplicate")
	}
	for i := 1; i < maxAliasRetries; i++ {
		if !run(i) {
			t.Fatal("missing retry")
		}
	}
	if run(maxAliasRetries) || int(c.calls.Load()) != maxAliasRetries+1 {
		t.Fatal("limit")
	}
	w.Stop()
	if run(0) {
		t.Fatal("retired")
	}
}
func TestWakeAliasStopAndFilter(t *testing.T) {
	r, w, c := newWakeTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if queryAlias(ctx, "www.apple.com.") != 0 {
		t.Fatal("parent")
	}
	q := new(D.Msg).SetQuestion("private.invalid.", D.TypeA)
	if r.aliases.attempt(ctx, q.Question[0]) != nil {
		t.Fatal("internal query")
	}
	w.Arm()
	result := make(chan int, 1)
	go func() { result <- queryAlias(ctx, "private.invalid.") }()
	<-c.first
	time.Sleep(15 * time.Millisecond)
	w.Stop()
	if <-result != D.RcodeServerFailure || c.calls.Load() != 1 {
		t.Fatal("superseded")
	}
	r.ClearCache()
	if _, ok := r.aliases.recent.Get(r.aliases.key("private.invalid.")); ok {
		t.Fatal("history retained after explicit clear")
	}
}

// A background refresh may share its flight after the foreground has
// replied. Service sets the foreground source on return from ExchangeContext.
type wakeSharedRefreshClient struct {
	syntheticAnswer
	started chan struct{}
	release chan struct{}
}

func (c *wakeSharedRefreshClient) ExchangeContext(ctx context.Context, m *D.Msg) (*D.Msg, error) {
	select {
	case c.started <- struct{}{}:
	default:
	}
	select {
	case <-c.release:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	reply, err := c.syntheticAnswer.ExchangeContext(ctx, m)
	reply.Answer = reply.Answer[1:]
	return reply, err
}

func TestWakeAliasSharedRefresh(t *testing.T) {
	old := resolver.DefaultService
	defer func() { resolver.SetWakeDNSHook(nil); resolver.DefaultService = old }()
	c := &wakeSharedRefreshClient{started: make(chan struct{}, 1), release: make(chan struct{})}
	r := NewResolverFromClient(c)
	resolver.DefaultService = &Service{handler: withResolver(r, true)}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	q := new(D.Msg).SetQuestion("www.apple.com.", D.TypeA)
	stale, _ := c.syntheticAnswer.ExchangeContext(ctx, q)
	stale.Answer = stale.Answer[1:]
	r.cache.SetWithExpire(q.Question[0].String(), stale, time.Now().Add(-time.Second))
	rows := make(chan resolver.WakeDNSRecord, 48)
	resolver.SetWakeDNSHook(func(e resolver.WakeDNSRecord) { rows <- e })
	// Complete the blocked network operation independently of client writes.
	go func() { <-c.started; time.Sleep(50 * time.Millisecond); close(c.release) }()
	for i := 0; i < 2; i++ {
		if queryAlias(ctx, "www.apple.com.") != 0 {
			t.Fatal("missing stale response")
		}
	}
	sent, shared := 0, 0
	for sent < 2 || shared < 2 {
		select {
		case e := <-rows:
			if e.Step == "sent" && e.Source == "raw" {
				sent++
			}
			if e.Step == "refresh_shared" && e.Source == "raw" && e.Cache == "none" {
				shared++
			}
		case <-ctx.Done():
			t.Fatal("missing observer events")
		}
	}
}
