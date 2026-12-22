package dialer

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/component/uplink"
)

type sixAddresses struct{ resolver.Resolver }

// Reach the real net.Dialer socket control for the 114-start incident size.
// Refuse every socket before connect(2). No packet leaves the test process.
func TestMobileSocketBurst(t *testing.T) {
	uplink.SetCellular("en28")
	defer uplink.SetCellular("")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	const n = 114
	var mu sync.Mutex
	var times []time.Time
	var active, peak int
	gate := make(chan struct{})
	refuse := errors.New("fixture stopped before connect")
	d := &net.Dialer{ControlContext: func(ctx context.Context, network, address string, _ syscall.RawConn) error {
		mu.Lock()
		times = append(times, time.Now())
		active++
		if active > peak {
			peak = active
		}
		if len(times) == 8 {
			close(gate)
		}
		mu.Unlock()
		select {
		case <-gate:
		case <-ctx.Done():
		}
		mu.Lock()
		active--
		mu.Unlock()
		return refuse
	}}
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := DialContext(ctx, "tcp4", "192.0.2.1:443", WithNetDialer(d))
			if !errors.Is(err, refuse) {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if len(times) != n || peak != 8 {
		t.Fatalf("starts=%d peak=%d", len(times), peak)
	}
	for i := 24; i < n; i++ {
		if times[i].Sub(times[i-24]) < 980*time.Millisecond {
			t.Fatalf("burst near attempt %d", i)
		}
	}
	t.Logf("socket starts=%d peak=%d first-to-last=%s", len(times), peak, times[n-1].Sub(times[0]))
}

func (sixAddresses) Invalid() bool { return true }
func (sixAddresses) LookupIPv4(context.Context, string) ([]netip.Addr, error) {
	var ips []netip.Addr
	for i := 1; i <= 6; i++ {
		ips = append(ips, netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}))
	}
	return ips, nil
}

func TestCellularRealDialBudget(t *testing.T) {
	prior := GetTcpConcurrent()
	SetTcpConcurrent(true)
	defer SetTcpConcurrent(prior)
	defer uplink.SetCellular("")
	for _, tc := range []struct {
		label, link string
		count, peak int
		hold        bool
	}{
		{"wifi", "", 4, 24, true}, {"mobile", "en28", 4, 8, true}, {"back-to-wifi", "", 4, 24, true},
		{"mobile-failures", "en28", 7, 8, false},
	} {
		tc := tc
		t.Run(tc.label, func(t *testing.T) {
			uplink.SetCellular(tc.link)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			var mu sync.Mutex
			var starts []time.Time
			var active, peak int
			gate := make(chan struct{})
			hit := make(chan struct{})
			exited := make(chan struct{}, tc.count*6)
			fake := NetDialerFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
				mu.Lock()
				starts = append(starts, time.Now())
				active++
				if active > peak {
					peak = active
					if peak == tc.peak {
						close(hit)
					}
				}
				mu.Unlock()
				defer func() {
					mu.Lock()
					active--
					mu.Unlock()
					exited <- struct{}{}
				}()
				if tc.hold {
					select {
					case <-ctx.Done():
						return nil, ctx.Err()
					case <-gate:
					}
					c, peer := net.Pipe()
					peer.Close()
					return c, nil
				}
				return nil, errors.New("synthetic refusal")
			})
			var wg sync.WaitGroup
			for i := 0; i < tc.count; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					c, err := DialContext(ctx, "tcp4", "fixture.invalid:443", WithResolver(sixAddresses{}), WithNetDialer(fake))
					if (err == nil) != tc.hold {
						t.Errorf("unexpected result: %v", err)
					}
					if c != nil {
						c.Close()
					}
				}()
			}
			if tc.hold {
				select {
				case <-hit:
					close(gate)
				case <-ctx.Done():
					t.Fatal("first wave timed out")
				}
			}
			wg.Wait()
			// DialContext returns on the first success. Retire the losing
			// attempts too before switching the simulated network.
			if tc.hold {
				for i := 0; i < tc.peak; i++ {
					select {
					case <-exited:
					case <-ctx.Done():
						t.Fatal("stale dial after race")
					}
				}
			}
			mu.Lock()
			defer mu.Unlock()
			if peak > tc.peak || tc.hold && peak != tc.peak {
				t.Errorf("peak=%d", peak)
			}
			if !tc.hold && len(starts) != tc.count*6 {
				t.Errorf("lost retries: %d", len(starts))
			}
			sort.Slice(starts, func(i, j int) bool { return starts[i].Before(starts[j]) })
			// The test records entry to the fake after admission. Allow 5 ms
			// scheduling jitter here. Window boundaries are tested exactly in uplink.
			for i := 24; i < len(starts); i++ {
				if starts[i].Sub(starts[i-24]) < 995*time.Millisecond {
					t.Fatal("over 24 starts/second")
				}
			}
			t.Logf("%s logical=%d addresses=6 peak=%d starts=%d span=%s", tc.label, tc.count, peak, len(starts), starts[len(starts)-1].Sub(starts[0]))
		})
	}
}

func TestCellularFastAddressAndCancellation(t *testing.T) {
	uplink.SetCellular("en28")
	defer uplink.SetCellular("")
	var calls atomic.Int32
	fast := NetDialerFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
		calls.Add(1)
		c, r := net.Pipe()
		r.Close()
		return c, nil
	})
	ips, _ := sixAddresses{}.LookupIPv4(context.Background(), "")
	c, err := parallelDialContext(context.Background(), "tcp4", ips, "443", option{netDialer: fast})
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if calls.Load() != 1 {
		t.Fatal("started unnecessary races", calls.Load())
	}
	canceled := make(chan struct{})
	second := NetDialerFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == net.JoinHostPort(ips[0].String(), "443") {
			<-ctx.Done()
			close(canceled)
			return nil, ctx.Err()
		}
		return fast(ctx, network, addr)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c, err = parallelDialContext(ctx, "tcp4", ips, "443", option{netDialer: second})
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	select {
	case <-canceled:
	case <-time.After(time.Second):
		t.Fatal("losing address not canceled")
	}
}
