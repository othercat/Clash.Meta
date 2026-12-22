package uplink

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

func cellular(t *testing.T) *Policy {
	t.Helper()
	SetCellular("en28")
	t.Cleanup(func() { SetCellular("") })
	return Current()
}

func TestCellularScopeAndRouteChange(t *testing.T) {
	pub := netip.MustParseAddr("192.0.2.1")
	if ForTCP("tcp", "en28", pub) != nil {
		t.Fatal("default budget should be off")
	}
	p := cellular(t)
	for _, tt := range []struct {
		n, i, addr string
		want       bool
	}{
		{"tcp", "en28", "192.0.2.1", true},
		{"tcp6", "", "2001:db8::1", true},
		{"tcp4", "en0", "192.0.2.1", false},
		{"tcp", "utun8", "192.0.2.1", false},
		{"udp", "en28", "192.0.2.1", false},
		{"tcp", "en28", "::ffff:127.0.0.1", false},
		{"tcp", "", "10.1.1.1", false},
		{"tcp", "", "192.168.2.14", false},
		{"tcp", "", "172.20.10.1", false},
		{"tcp", "", "fe80::1", false},
		{"tcp", "", "fd00::42", false},
	} {
		if (ForTCP(tt.n, tt.i, netip.MustParseAddr(tt.addr)) != nil) != tt.want {
			t.Fatal(tt)
		}
	}
	SetCellular("en28")
	if p != Current() {
		t.Fatal("duplicate notification refilled budget")
	}
	SetCellular("")
	select {
	case <-p.retired:
	default:
		t.Fatal("stale budget")
	}
	if ForTCP("tcp", "", pub) != nil {
		t.Fatal("still throttling Wi-Fi")
	}
}

func TestSlidingSecondIncludesFailedStarts(t *testing.T) {
	var w window
	base := time.Now()
	for i := 0; i < maxStarts; i++ {
		at := base.Add(time.Duration(i) * time.Millisecond)
		if d := w.delay(at, maxDials, maxStarts); d != 0 {
			t.Fatal(d)
		}
		w.start(at)
		w.active--
	}
	for i := 0; i < maxStarts; i++ {
		at := base.Add(time.Second + time.Duration(i)*time.Millisecond)
		if w.delay(at.Add(-time.Nanosecond), maxDials, maxStarts) <= 0 {
			t.Fatal("early start", i)
		}
		if d := w.delay(at, maxDials, maxStarts); d != 0 {
			t.Fatal("slot not released", i, d)
		}
		w.start(at)
		w.active--
	}
}

func waitForQueue(t *testing.T, p *Policy, k class) {
	t.Helper()
	until := time.Now().Add(2 * time.Second)
	for time.Now().Before(until) {
		p.mu.Lock()
		n := p.waiters[k].Len()
		p.mu.Unlock()
		if n > 0 {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("request did not queue", k)
}

func TestPriorityCancellationAndUnmeteredWakeup(t *testing.T) {
	p := cellular(t)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	for i := 0; i < maxDials; i++ {
		if ok, err := p.acquire(ctx, traffic); !ok || err != nil {
			t.Fatal(err)
		}
	}
	order := make(chan class, 3)
	for _, k := range []class{background, manual, traffic} {
		go func(k class) {
			if ok, err := p.acquire(ctx, k); ok && err == nil {
				order <- k
			}
		}(k)
		waitForQueue(t, p, k)
	}
	for _, k := range []class{traffic, manual, background} {
		p.release(traffic)
		select {
		case got := <-order:
			if got != k {
				t.Fatal("priority", got, k)
			}
		case <-ctx.Done():
			t.Fatal("waiter stuck")
		}
	}
	stopCtx, stop := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { _, err := p.acquire(stopCtx, traffic); done <- err }()
	waitForQueue(t, p, traffic)
	stop()
	if !errors.Is(<-done, context.Canceled) {
		t.Fatal("lost cancellation")
	}
	go func() {
		_, err := p.Dial(ctx, func() (net.Conn, error) { return nil, nil })
		done <- err
	}()
	waitForQueue(t, p, traffic)
	SetCellular("")
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("Wi-Fi waiter retained")
	}
}

func TestTestDialReservationAndCongestion(t *testing.T) {
	p := cellular(t)
	ctx := context.Background()
	for i := 0; i < maxTestDials; i++ {
		if held, err := p.acquire(ctx, manual); !held || err != nil {
			t.Fatal(err)
		}
	}
	short, cancel := context.WithTimeout(ctx, 30*time.Millisecond)
	defer cancel()
	if _, err := p.acquire(short, background); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	if held, err := p.acquire(ctx, traffic); !held || err != nil {
		t.Fatal("data slot blocked", err)
	}
	p.release(traffic)
	p.release(manual)
	p.release(manual)
	now := time.Now()
	p.record(now.Add(-12*time.Second), 11, 11)
	p.record(now, 1000, 12)
	if p.Paused() {
		t.Fatal("low ratio triggered pause")
	}
	p.record(now.Add(11*time.Second), 30, 7)
	p.record(now.Add(12*time.Second), 20, 5)
	if !p.Paused() {
		t.Fatal("burst undetected")
	}
	if _, err := p.BeginProbe(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal("automatic test allowed", err)
	}
	if _, err := p.acquire(ctx, background); !errors.Is(err, context.Canceled) {
		t.Fatal("queued probe allowed", err)
	}
	for _, k := range []class{manual, traffic} {
		if held, err := p.acquire(ctx, k); !held || err != nil {
			t.Fatal("paused valid request", k, err)
		}
		p.release(k)
	}
	if d := p.pausedUntil.Sub(now.Add(12 * time.Second)); d != time.Minute {
		t.Fatal(d)
	}
	p.pausedUntil = time.Now().Add(-time.Second)
	release, err := p.BeginProbe(ctx)
	if err != nil {
		t.Fatal("pause did not expire", err)
	}
	release()
	p.record(time.Now(), 20, 15)
	SetCellular("en9")
	if Current().Paused() {
		t.Fatal("old congestion affected new route")
	}
}

func TestOneAutomaticSlotAndSpacing(t *testing.T) {
	p := cellular(t)
	release, err := p.BeginProbe(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, err = p.BeginProbe(ctx); err == nil {
		t.Fatal("second automatic probe admitted")
	}
	release()
	ctx2, cancel2 := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel2()
	if _, err = p.BeginProbe(ctx2); err == nil {
		t.Fatal("spacing not enforced")
	}
	if len(p.automatic) != 0 {
		t.Fatal("cancellation leaked automatic slot")
	}
}
