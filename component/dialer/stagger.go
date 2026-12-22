package dialer

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"
)

// On a mobile link, give the first address a head start. Keep at most two
// candidates racing, replace failed attempts immediately, and cancel losers
// (including any still waiting for admission) on the first success.
func staggeredDialContext(parent context.Context, network string, ips []netip.Addr, port string, opt option) (net.Conn, error) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	results := make(chan dialResult)
	pending := 0
	start := func(ip netip.Addr) {
		pending++
		go func() {
			c, err := dialContext(ctx, network, ip, port, opt)
			select {
			case results <- dialResult{Conn: c, error: err}:
			case <-ctx.Done():
				if c != nil {
					_ = c.Close()
				}
			}
		}()
	}
	timer := time.NewTimer(200 * time.Millisecond)
	defer timer.Stop()
	start(ips[0])
	ips = ips[1:]
	var errs []error
	for pending > 0 {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-timer.C:
		case r := <-results:
			if r.error == nil {
				return r.Conn, nil
			}
			pending--
			errs = append(errs, r.error)
		}
		if len(ips) != 0 && ctx.Err() == nil {
			start(ips[0])
			ips = ips[1:]
		}
	}
	return nil, errors.Join(errs...)
}
