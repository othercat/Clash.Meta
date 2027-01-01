package dialer

import (
	"context"
	"errors"
	"hash/maphash"
	"net"
	"syscall"
	"time"
)

// RedialDetail belongs to the extra socket only. Labels expire with the
// physical wake window. They are never derived from a persisted key.
type RedialDetail struct {
	Status, Stop           string
	Peer                   uint32
	Delay, Elapsed, Budget time.Duration
}

type redialTrace struct {
	done   chan struct{}
	sample RedialDetail // written by the fresh dial, then published by closing done
}

func (w *WakeWindow) peer(address string) uint32 {
	return uint32(maphash.String(w.seed, address))
}

func redialStatus(err error) string {
	var ne net.Error
	switch {
	case err == nil:
		return "connected"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return "timeout"
	case errors.Is(err, syscall.EHOSTUNREACH):
		return "host_unreachable"
	case errors.Is(err, syscall.ENETUNREACH):
		return "net_unreachable"
	case errors.Is(err, syscall.ENETDOWN):
		return "net_down"
	case errors.Is(err, syscall.EADDRNOTAVAIL):
		return "addr_unavailable"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused"
	case errors.Is(err, syscall.ECONNRESET):
		return "reset"
	case errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):
		return "blocked"
	default:
		return "other"
	}
}

func (r *wakeRace) observeFresh(ctx context.Context, start time.Time, err error, skip string) {
	end := time.Now()
	v := &r.detail.sample
	v.Stop = "none"
	if start.IsZero() {
		v.Status = "skipped"
		v.Delay = end.Sub(r.granted)
	} else {
		v.Delay = start.Sub(r.granted)
		v.Elapsed = end.Sub(start)
		v.Status = redialStatus(err)
		if limit, ok := ctx.Deadline(); ok && limit.After(start) {
			v.Budget = limit.Sub(start)
		}
	}
	// Preserve the actual return category even if cancellation races with a
	// successful connect. A missing cancellation signal is not a timeout.
	switch {
	case skip != "":
		v.Stop = skip
	case ctx.Err() == nil:
	case r.w.ctx.Err() != nil:
		v.Stop = "window"
	case r.parent.Err() == context.DeadlineExceeded:
		v.Stop = "request_timeout"
	case r.parent.Err() != nil:
		v.Stop = "request_cancel"
	case ctx.Err() == context.DeadlineExceeded:
		v.Stop = "connect_timeout"
	case r.ctx.Err() != nil:
		v.Stop = "race_end"
	default:
		v.Stop = "canceled"
	}
	close(r.detail.done)
}

// The winning connection must not wait on a losing syscall. Normally both
// results are present by first reply. Only delay the diagnostic if needed.
func (s SocketTiming) FinishRedial(report func(RedialDetail)) {
	d := s.detail
	if d == nil {
		report(RedialDetail{})
		return
	}
	select {
	case <-d.done:
		report(d.sample)
	default:
		go func() {
			select {
			case <-d.done:
				report(d.sample)
			case <-time.After(1250 * time.Millisecond):
				report(RedialDetail{Status: "unobserved", Stop: "unknown"})
			}
		}()
	}
}
