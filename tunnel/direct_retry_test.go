package tunnel

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"syscall"
	"testing"

	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/resolver"
)

// Exercise the socket dialer and tunnel retry loop without external traffic.
func TestDirectIPv6NoRouteRetry(t *testing.T) {
	oldHook, oldIPv6 := dialer.DefaultSocketHook, resolver.DisableIPv6
	t.Cleanup(func() { dialer.DefaultSocketHook, resolver.DisableIPv6 = oldHook, oldIPv6 })
	resolver.DisableIPv6 = false
	var unreachable error = syscall.EHOSTUNREACH
	if runtime.GOOS == "windows" {
		unreachable = syscall.Errno(10065) // WSAEHOSTUNREACH
	}
	for _, tc := range []struct {
		name, address string
		optIn, udp    bool
		cause         error
		attempts      int
	}{
		{"ipv6", "::1", true, false, unreachable, 1},
		{"udp-setup", "::1", true, true, unreachable, 1},
		{"default", "::1", false, false, unreachable, 10},
		{"ipv4", "127.0.0.1", true, false, unreachable, 10},
		{"retryable", "::1", true, false, syscall.ECONNREFUSED, 10},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := []dialer.Option{dialer.WithPreferIPv4()}
			if tc.optIn {
				opts = append(opts, dialer.WithFailFastIPv6NoRoute())
			}
			calls := 0
			dialer.DefaultSocketHook = func(network, address string, conn syscall.RawConn) error { return tc.cause }
			target := netip.AddrPortFrom(netip.MustParseAddr(tc.address), 443)
			_, err := retry(context.Background(), func(ctx context.Context) (net.Addr, error) {
				calls++
				if tc.udp {
					pc, err := dialer.ListenPacket(ctx, "udp", "", target, opts...)
					if err == nil {
						pc.Close()
					}
					return nil, err
				}
				conn, err := dialer.DialContext(ctx, "tcp", target.String(), opts...)
				if err == nil {
					conn.Close()
				}
				return nil, err
			}, nil)
			if calls != tc.attempts || !errors.Is(err, tc.cause) {
				t.Fatalf("got %d calls and %v, want %d and original errno", calls, err, tc.attempts)
			}
		})
	}
}
