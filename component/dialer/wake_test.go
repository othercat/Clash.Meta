package dialer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/uplink"
)

func testWindow(t *testing.T) *WakeWindow {
	t.Helper()
	w := NewWakeWindow()
	w.Arm("en-test")
	t.Cleanup(w.Stop)
	if watching.Load() != w {
		t.Fatal("stale window")
	}
	return w
}

func TestWakeTicketScope(t *testing.T) {
	ctx := context.Background()
	if WithWakeRetry(ctx) != ctx {
		t.Fatal("idle overhead")
	}
	w := testWindow(t)
	if takeWakeTicket(ctx, "tcp", option{}) != nil || takeWakeTicket(WithWakeRetry(uplink.WithProbe(ctx, true)), "tcp", option{}) != nil {
		t.Fatal("unsolicited retry")
	}
	ticket := WithWakeRetry(ctx)
	for _, o := range []option{{tfo: true}, {mpTcp: true}, {prefer: 6}, {netDialer: &net.Dialer{}}} {
		if takeWakeTicket(ticket, "tcp", o) != nil {
			t.Fatal("unsupported dial")
		}
	}
	for _, n := range []string{"udp", "tcp6", "udp4"} {
		if takeWakeTicket(ticket, n, option{}) != nil {
			t.Fatal("unsupported network")
		}
	}
	if takeWakeTicket(ticket, "tcp", option{}) != w || takeWakeTicket(ticket, "tcp", option{}) != nil {
		t.Fatal("ticket reuse")
	}
	stale := WithWakeRetry(ctx)
	w.Stop()
	next := testWindow(t)
	w.Recover()
	if takeWakeTicket(stale, "tcp", option{}) != nil || watching.Load() != next {
		t.Fatal("stale wake")
	}
}

func TestWakeRaceOutcomes(t *testing.T) {
	for _, outcome := range []string{"won", "original", "failed", "stopped"} {
		t.Run(outcome, func(t *testing.T) {
			w := testWindow(t)
			r := &wakeRace{w: w}
			var o SocketObservation
			ctx, cancel := context.WithTimeout(o.Context(context.Background()), 3*time.Second)
			defer cancel()
			first := make(chan struct{})
			second := make(chan struct{})
			lost := make(chan struct{})
			fail := errors.New("original failed")
			winner, peer := net.Pipe()
			defer winner.Close()
			defer peer.Close()
			late, other := net.Pipe()
			defer late.Close()
			defer other.Close()
			var calls atomic.Int32
			dial := func(child context.Context) (net.Conn, error) {
				if calls.Add(1) == 1 {
					close(first)
					select {
					case <-second:
					case <-ctx.Done():
						return nil, ctx.Err()
					}
					switch outcome {
					case "won":
						<-child.Done()
						close(lost)
						return late, nil
					case "failed":
						return nil, fail
					case "stopped":
						<-lost
					}
					return winner, nil
				}
				close(second)
				d, ok := child.Deadline()
				if !ok || time.Until(d) > time.Second {
					t.Error("unbounded fresh dial")
				}
				switch outcome {
				case "won":
					return winner, nil
				case "stopped":
					w.Stop()
					<-child.Done()
					close(lost)
					return nil, child.Err()
				case "original":
					<-child.Done()
					close(lost)
					return late, nil
				}
				return nil, errors.New("new failed")
			}
			go func() {
				select {
				case <-first:
					w.Recover()
					w.Recover()
				case <-ctx.Done():
				}
			}()
			got, err := r.run(ctx, func(context.Context) (net.Conn, error) {
				return r.watch("en-test", "test:443", netip.MustParseAddr("192.0.2.1"), dial)
			})
			result := o.Snapshot()
			expected := outcome
			if outcome == "stopped" {
				expected = "original"
			}
			if calls.Load() != 2 || result.Redial != expected || result.RedialStart.IsZero() {
				t.Fatal("wrong disposition", calls.Load(), result.Redial)
			}
			detail := make(chan RedialDetail, 1)
			result.FinishRedial(func(d RedialDetail) { detail <- d })
			select {
			case d := <-detail:
				if d.Peer != w.peer("test:443") || d.Budget <= 0 || d.Budget > time.Second || d.Elapsed < 0 {
					t.Fatal("invalid extra timing")
				}
				switch outcome {
				case "won":
					if d.Status != "connected" || d.Stop != "none" {
						t.Fatal("winning observation", d.Status, d.Stop)
					}
				case "original":
					if d.Status != "connected" || d.Stop != "race_end" {
						t.Fatal("late connection not distinguished", d.Status, d.Stop)
					}
				case "failed":
					if d.Status != "other" || d.Stop != "none" {
						t.Fatal("failure attribution")
					}
				case "stopped":
					if d.Status != "canceled" || d.Stop != "window" {
						t.Fatal("window attribution")
					}
				}
			case <-ctx.Done():
				t.Fatal("missing terminal state")
			}
			if outcome == "failed" {
				if got != nil || err != fail {
					t.Fatal("wrong error")
				}
			} else if got != winner || err != nil {
				t.Fatal("wrong winner", err)
			}
			if outcome == "won" || outcome == "original" {
				_ = other.SetReadDeadline(time.Now().Add(time.Second))
				if _, err := other.Read(make([]byte, 1)); err != io.EOF {
					t.Fatal("late connection leaked", err)
				}
			}
		})
	}
}

func TestWakeFanoutLimits(t *testing.T) {
	w := testWindow(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	launches := make(chan string, 32)
	var races []*wakeRace
	add := func(r *wakeRace, addr string) {
		w.pending.PushFront(&wakeSocket{r, addr, func(context.Context) (net.Conn, error) {
			launches <- addr
			return nil, errors.New("no peer")
		}})
	}
	for i := 0; i < 12; i++ {
		r := &wakeRace{w: w, ctx: ctx, results: make(chan wakeResult, 1)}
		races = append(races, r)
		add(r, fmt.Sprint(i))
		add(r, fmt.Sprint(i+1))
	}
	races[11].connected = true
	short, done := context.WithTimeout(ctx, 100*time.Millisecond)
	defer done()
	races[10].ctx = short
	w.Recover()
	w.Recover()
	seen := map[string]bool{}
	for i, r := range races {
		if (i < 2 || i >= 10) != r.grantTime().IsZero() {
			t.Fatal("wrong priority or limit", i)
		}
		if r.grantTime().IsZero() {
			continue
		}
		select {
		case got := <-launches:
			if seen[got] {
				t.Fatal("duplicate endpoint")
			}
			seen[got] = true
		case <-ctx.Done():
			t.Fatal("missing socket")
		}
	}
	if len(seen) != maxWakeDials || watching.Load() != nil {
		t.Fatal("burst limit")
	}
}

func TestWakeSkipLocalAndOtherInterface(t *testing.T) {
	w := testWindow(t)
	r := &wakeRace{w: w, ctx: context.Background()}
	for _, s := range []struct{ iface, ip string }{{"en-test", "127.0.0.1"}, {"en-test", "192.168.1.1"}, {"en-other", "192.0.2.1"}, {"en-test", "2001:db8::1"}} {
		_, _ = r.watch(s.iface, "addr", netip.MustParseAddr(s.ip), func(context.Context) (net.Conn, error) {
			if w.pending.Len() != 0 {
				t.Fatal("ineligible socket registered")
			}
			return nil, errors.New("fixture")
		})
	}
}

func TestWakeRedialFailureBeforeWinner(t *testing.T) {
	w := testWindow(t)
	r := &wakeRace{w: w}
	var o SocketObservation
	ctx, cancel := context.WithTimeout(o.Context(context.Background()), 2*time.Second)
	defer cancel()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	var count atomic.Int32
	first := make(chan struct{})
	go func() {
		select {
		case <-first:
			w.Recover()
		case <-ctx.Done():
		}
	}()
	got, err := r.run(ctx, func(context.Context) (net.Conn, error) {
		return r.watch("en-test", "candidate", netip.MustParseAddr("192.0.2.1"), func(c context.Context) (net.Conn, error) {
			if count.Add(1) == 1 {
				close(first)
				for {
					w.mu.Lock()
					d := r.detail
					w.mu.Unlock()
					if d != nil {
						select {
						case <-d.done:
							return a, nil
						case <-c.Done():
							return nil, c.Err()
						}
					}
					select {
					case <-time.After(time.Millisecond):
					case <-c.Done():
						return nil, c.Err()
					}
				}
			}
			return nil, &net.OpError{Op: "dial", Err: syscall.EHOSTUNREACH}
		})
	})
	if got != a || err != nil || count.Load() != 2 {
		t.Fatal("wrong winner", err)
	}
	s := o.Snapshot()
	done := make(chan RedialDetail, 1)
	s.FinishRedial(func(v RedialDetail) { done <- v })
	v := <-done
	if s.Redial != "original" || v.Status != "host_unreachable" || v.Stop != "none" || v.Elapsed+v.Delay > s.RedialDecision {
		t.Fatal("early failure", v.Status, v.Stop)
	}
}

func TestWakeRedialReturnsBeforeLoser(t *testing.T) {
	w := testWindow(t)
	r := &wakeRace{w: w}
	var o SocketObservation
	ctx, cancel := context.WithTimeout(o.Context(context.Background()), 2*time.Second)
	defer cancel()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	var count atomic.Int32
	first, second, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		select {
		case <-first:
			w.Recover()
		case <-ctx.Done():
		}
	}()
	got, err := r.run(ctx, func(context.Context) (net.Conn, error) {
		return r.watch("en-test", "candidate", netip.MustParseAddr("192.0.2.1"), func(c context.Context) (net.Conn, error) {
			if count.Add(1) == 1 {
				close(first)
				select {
				case <-second:
					return a, nil
				case <-c.Done():
					return nil, c.Err()
				}
			}
			close(second)
			<-c.Done()
			select {
			case <-release:
			case <-ctx.Done():
			}
			return nil, c.Err()
		})
	})
	if got != a || err != nil || count.Load() != 2 {
		t.Fatal("winner delayed", err)
	}
	s := o.Snapshot()
	done := make(chan RedialDetail, 1)
	s.FinishRedial(func(v RedialDetail) { done <- v })
	select {
	case <-done:
		t.Fatal("reported while pending")
	default:
	}
	close(release)
	select {
	case v := <-done:
		if v.Status != "canceled" || v.Stop != "race_end" || v.Elapsed+v.Delay < s.RedialDecision {
			t.Fatal("missing late cancellation", v.Status, v.Stop)
		}
	case <-ctx.Done():
		t.Fatal("missing late record")
	}
}

func TestWakeRedialReasons(t *testing.T) {
	for err, label := range map[error]string{syscall.ECONNRESET: "reset", syscall.ETIMEDOUT: "timeout", syscall.ECONNREFUSED: "refused", context.Canceled: "canceled", syscall.EADDRNOTAVAIL: "addr_unavailable", syscall.ENETUNREACH: "net_unreachable", syscall.ENETDOWN: "net_down", syscall.EACCES: "blocked", errors.New("private error"): "other"} {
		if redialStatus(&net.OpError{Op: "dial", Err: err}) != label {
			t.Fatal(label)
		}
	}
	w := testWindow(t)
	if w.peer("A") != w.peer("A") || w.peer("A") == w.peer("B") {
		t.Fatal("wrong peer mapping")
	}
	w.Stop()
	x := testWindow(t)
	if w.peer("A") == x.peer("A") {
		t.Fatal("peer seed persisted")
	}
}
