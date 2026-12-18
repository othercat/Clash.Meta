package adapter

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/transport/socks5"
)

type phantomFixture struct {
	*outbound.Base
	start          func(context.Context) error
	singleResponse string
}

func (f *phantomFixture) ProxyInfo() C.ProxyInfo { return C.ProxyInfo{Fishport: true} }
func (f *phantomFixture) DialContext(ctx context.Context, _ *C.Metadata) (C.Conn, error) {
	if err := f.start(ctx); err != nil {
		return nil, err
	}
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		r := bufio.NewReader(server)
		for {
			req, err := http.ReadRequest(r)
			if err != nil {
				return
			}
			req.Body.Close()
			if f.singleResponse != "" {
				_, _ = io.WriteString(server, f.singleResponse)
				return
			}
			if _, err = io.WriteString(server, "HTTP/1.1 204 No Content\r\n\r\n"); err != nil {
				return
			}
		}
	}()
	return outbound.NewConn(client, f), nil
}

func fakePhantom(name string, fn func(context.Context) error) *Proxy {
	return NewProxy(&phantomFixture{Base: outbound.NewBase(outbound.BaseOption{Name: name, Type: C.Socks5}), start: fn})
}

func awaitProbes(t *testing.T, q *fishportQueue, n, subscribers int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		q.mu.Lock()
		ready := len(q.calls) == n && (n == 0 || q.calls[n-1].waiters == subscribers)
		q.mu.Unlock()
		if ready {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("probe queue did not reach expected size", n, subscribers)
}

func TestFishportSerializes24RoutesAndSharesMatchingTests(t *testing.T) {
	var q fishportQueue
	var active, peak, physical atomic.Int32
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	gate := make(chan struct{})
	const url = "http://test.invalid/custom"
	results := make(chan error, 48)
	var nodes []*Proxy
	for i := 0; i < 24; i++ {
		index := i
		p := fakePhantom(fmt.Sprint(i), func(ctx context.Context) error {
			n := active.Add(1)
			defer active.Add(-1)
			if n > peak.Load() {
				peak.Store(n)
			}
			if physical.Add(1) != int32(index+1) {
				return errors.New("not FIFO")
			}
			select {
			case <-gate:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
		nodes = append(nodes, p)
		for j := 0; j < 2; j++ {
			go func() {
				ms, err := q.test(ctx, p, url, nil)
				if err == nil && ms == 0 {
					err = errors.New("missing delay")
				}
				results <- err
			}()
		}
		awaitProbes(t, &q, i+1, 2)
	}
	close(gate)
	for i := 0; i < 48; i++ {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	if peak.Load() != 1 || physical.Load() != 24 {
		t.Fatal(peak.Load(), physical.Load())
	}
	for _, p := range nodes {
		if len(p.DelayHistory()) != 1 || !p.AliveForTestUrl(url) {
			t.Fatal("bad history", p.Name())
		}
	}
}

func TestFishportUnifiedDelayOneResponse(t *testing.T) {
	previous := UnifiedDelay.Load()
	UnifiedDelay.Store(true)
	defer UnifiedDelay.Store(previous)
	expected, err := utils.NewUnsignedRanges[uint16]("204")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		status, header string
		valid          bool
	}{
		{"204 No Content", "Connection: close\r\n", true},
		{"204 No Content", "", true},
		{"503 Unavailable", "Connection: close\r\n", false},
	} {
		p := NewProxy(&phantomFixture{
			Base:           outbound.NewBase(outbound.BaseOption{Name: "one-head", Type: C.Socks5}),
			start:          func(context.Context) error { return nil },
			singleResponse: "HTTP/1.1 " + tc.status + "\r\n" + tc.header + "Content-Length: 0\r\n\r\n",
		})
		const url = "http://single.test/"
		delay, err := p.URLTest(context.Background(), url, expected)
		if (err == nil) != tc.valid || (delay > 0) != tc.valid || p.AliveForTestUrl(url) != tc.valid {
			t.Fatalf("first HEAD %q, header %q: delay %d, err %v", tc.status, tc.header, delay, err)
		}
	}
}

func TestFishportCancellationAndRetry(t *testing.T) {
	var q fishportQueue
	gate := make(chan struct{})
	var tries atomic.Int32
	p := fakePhantom("not a name prefix", func(ctx context.Context) error {
		tries.Add(1)
		select {
		case <-gate:
			return socks5.ErrGeneralFailure
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	const url = "https://fixture.invalid/"
	first, leave := context.WithCancel(context.Background())
	defer leave()
	done := make(chan error, 3)
	run := func(ctx context.Context, url string) { _, e := q.test(ctx, p, url, nil); done <- e }
	go run(first, url)
	go run(context.Background(), url)
	awaitProbes(t, &q, 1, 2)
	leave()
	if !errors.Is(<-done, context.Canceled) {
		t.Fatal("cancelled result lost")
	}
	other, cancel := context.WithCancel(context.Background())
	go run(other, url+"b")
	awaitProbes(t, &q, 2, 1)
	cancel()
	if !errors.Is(<-done, context.Canceled) {
		t.Fatal("queued cancellation lost")
	}
	awaitProbes(t, &q, 1, 1)
	close(gate)
	if !errors.Is(<-done, ErrFishportSwitch) {
		t.Fatal("other waiter lost")
	}
	run(context.Background(), url)
	if !errors.Is(<-done, ErrFishportSwitch) || tries.Load() != 2 || len(p.DelayHistory()) != 2 {
		t.Fatal("stale probe cache or ghost attempt")
	}
}

func TestPhantomReplyReasons(t *testing.T) {
	for _, tc := range []struct {
		reply  error
		reason error
	}{
		{socks5.ErrGeneralFailure, ErrFishportSwitch},
		{socks5.ErrConnectionRefused, ErrFishportUpstream},
		{socks5.ErrTTLExpired, ErrFishportTimeout},
		{context.DeadlineExceeded, ErrFishportTimeout},
		{errors.New("unclassified"), ErrFishportRequest},
	} {
		p := fakePhantom("fixture", func(context.Context) error { return fmt.Errorf("wrapped: %w", tc.reply) })
		d, e := p.URLTest(context.Background(), "https://any.test/204", nil)
		if d != 0 || e != tc.reason || p.AliveForTestUrl("https://any.test/204") {
			t.Fatal(d, e, tc.reason)
		}
	}
}

func TestOnlyExplicitLocalPhantomIsQueued(t *testing.T) {
	opt := outbound.Socks5Option{Name: "Fishport", Server: "127.0.0.1", Port: 12345}
	ordinary, err := outbound.NewSocks5(opt)
	if err != nil || IsFishport(NewProxy(ordinary)) {
		t.Fatal("unrelated SOCKS misidentified")
	}
	opt.Fishport = true
	if _, err = outbound.NewSocks5(opt); err == nil {
		t.Fatal("accepted unpinned endpoint")
	}
}

func TestFishportRetiredProfileDropsQueuedWork(t *testing.T) {
	var q fishportQueue
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	entered := make(chan struct{})
	done := make(chan error, 2)
	p := fakePhantom("before", func(c context.Context) error {
		close(entered)
		<-c.Done()
		return c.Err()
	})
	go func() { _, e := q.test(ctx, p, "https://first.invalid", nil); done <- e }()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("did not start")
	}
	go func() { _, e := q.test(ctx, p, "https://second.invalid", nil); done <- e }()
	awaitProbes(t, &q, 2, 1)
	q.reset()
	for i := 0; i < 2; i++ {
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	}
	if len(p.DelayHistory()) != 0 {
		t.Fatal("retiring the profile changed its health")
	}
	awaitProbes(t, &q, 0, 0)
}
