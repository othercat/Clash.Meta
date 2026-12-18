package dialer

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"testing"
)

func TestIPv6NoRouteAtSocket(t *testing.T) {
	v4 := netip.MustParseAddr("192.0.2.2")
	v6 := netip.MustParseAddr("2001:db8::1")
	for _, tc := range []struct {
		name        string
		addr        netip.Addr
		err         error
		optIn, want bool
	}{
		{"v6-host", v6, hostUnreachable, true, true},
		{"v6-network", v6, networkUnreachable, true, true},
		{"default-direct", v6, hostUnreachable, false, false},
		{"ipv4", v4, hostUnreachable, true, false},
		{"mapped-ipv4", netip.MustParseAddr("::ffff:192.0.2.2"), networkUnreachable, true, false},
		{"timeout", v6, os.ErrDeadlineExceeded, true, false},
		{"mixed-errors", v6, errors.Join(hostUnreachable, os.ErrDeadlineExceeded), true, false},
		{"matching-text-only", v6, errors.New("no route to host"), true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opt := option{failFastIPv6NoRoute: tc.optIn, netDialer: NetDialerFunc(func(context.Context, string, string) (net.Conn, error) {
				return nil, os.NewSyscallError("connect", tc.err)
			})}
			_, err := dialContext(context.Background(), "tcp", tc.addr, "443", opt)
			if IsIPv6NoRoute(err) != tc.want || !errors.Is(err, tc.err) {
				t.Fatalf("unexpected disposition or lost cause: %v", err)
			}
		})
	}
	first := markRouteError(os.NewSyscallError("connect", hostUnreachable))
	second := markRouteError(networkUnreachable)
	if !IsIPv6NoRoute(fmt.Errorf("dial: %w", errors.Join(first, second))) {
		t.Fatal("multiple unreachable IPv6 destinations should end this attempt")
	}
	for _, err := range []error{nil, hostUnreachable, errors.Join(first, os.ErrDeadlineExceeded), errors.Join(first, networkUnreachable)} {
		if IsIPv6NoRoute(err) {
			t.Fatal("an unclassified candidate must retain the retry")
		}
	}
}
