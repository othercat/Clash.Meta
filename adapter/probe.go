package adapter

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/component/uplink"
	C "github.com/metacubex/mihomo/constant"
)

// One budget for all ordinary URL probes (UI, API and every provider). The
// data path never enters this queue. An explicit test gets the next free slot.
const OrdinaryProbeLimit = 4

var ordinaryProbes probeSlots

// A listener generation is shared by all managed providers, separate from
// each provider's cancellation. Closing admission before releasing any slot
// prevents a queued test starting while sibling providers are being stopped.
type ProbeSession struct{ stopped atomic.Bool }
type probeSessionKey struct{}

func (s *ProbeSession) Stop() {
	if s != nil {
		s.stopped.Store(true)
	}
}
func (s *ProbeSession) Stopped() bool { return s != nil && s.stopped.Load() }
func (s *ProbeSession) Bind(ctx context.Context) context.Context {
	if s == nil {
		return ctx
	}
	return context.WithValue(ctx, probeSessionKey{}, s)
}
func ProbeSessionFrom(ctx context.Context) *ProbeSession {
	s, _ := ctx.Value(probeSessionKey{}).(*ProbeSession)
	return s
}

type probeSlots struct {
	mu                sync.Mutex
	active            int
	manual, automatic []chan struct{}
}

func (s *probeSlots) acquire(ctx context.Context, automatic bool) error {
	s.mu.Lock()
	if err := ctx.Err(); err != nil {
		s.mu.Unlock()
		return err
	}
	if s.active < OrdinaryProbeLimit {
		s.active++
		s.mu.Unlock()
		return nil
	}
	queue := &s.manual
	if automatic {
		queue = &s.automatic
	}
	ready := make(chan struct{})
	*queue = append(*queue, ready)
	s.mu.Unlock()

	select {
	case <-ready:
		return nil
	case <-ctx.Done():
		s.mu.Lock()
		for i, w := range *queue {
			if w == ready {
				*queue = append((*queue)[:i], (*queue)[i+1:]...)
				s.mu.Unlock()
				return ctx.Err()
			}
		}
		s.mu.Unlock()
		// A release handed us the slot at the same time as cancellation.
		s.release()
		return ctx.Err()
	}
}

func (s *probeSlots) release() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, q := range []*[]chan struct{}{&s.manual, &s.automatic} {
		if len(*q) != 0 {
			close((*q)[0])
			(*q)[0] = nil
			*q = (*q)[1:]
			return
		}
	}
	s.active--
}

// Probe starts the per-node timeout after admission. A caller deadline (for
// example an HTTP request disappearing) still cancels a queued test.
func Probe(ctx context.Context, proxy C.Proxy, url string, expected utils.IntRanges[uint16], timeout time.Duration, automatic bool) (uint16, error) {
	link := uplink.Current()
	if link != nil {
		if automatic {
			release, err := link.BeginProbe(ctx)
			if err != nil {
				return 0, err
			}
			defer release()
		}
		ctx = uplink.WithProbe(ctx, automatic)
	}
	if IsFishport(proxy) {
		return proxy.URLTest(ctx, url, expected)
	}
	if err := ordinaryProbes.acquire(ctx, automatic); err != nil {
		return 0, err
	}
	defer ordinaryProbes.release()
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if ProbeSessionFrom(ctx).Stopped() || automatic && (link != uplink.Current() || link != nil && link.Paused()) {
		return 0, context.Canceled
	}
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	if p, ok := proxy.(*Proxy); ok {
		return p.urlTest(ctx, url, expected, false)
	}
	return proxy.URLTest(ctx, url, expected)
}
