package resolver

import (
	"context"
	"sync"
	"time"
)

// DNSObservation measures only exchanges on the supplied context. A and AAAA
// can overlap, so measure the union of their intervals instead of adding them.
type DNSObservation struct {
	mu               sync.Mutex
	active           int
	begin            time.Time
	elapsed          time.Duration
	hit, miss, stale bool
}

type observationKey struct{}

func (o *DNSObservation) Context(ctx context.Context) context.Context {
	return context.WithValue(ctx, observationKey{}, o)
}

func Observation(ctx context.Context) *DNSObservation {
	o, _ := ctx.Value(observationKey{}).(*DNSObservation)
	return o
}

func (o *DNSObservation) Begin() {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.active == 0 {
		o.begin = time.Now()
	}
	o.active++
}

func (o *DNSObservation) End(hit, stale bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.active--
	if o.active == 0 {
		o.elapsed += time.Since(o.begin)
	}
	o.hit = o.hit || hit
	o.miss = o.miss || !hit
	o.stale = o.stale || stale
}

func (o *DNSObservation) Snapshot() (time.Duration, string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	elapsed := o.elapsed
	if o.active > 0 {
		elapsed += time.Since(o.begin)
	}
	switch {
	case o.hit && o.miss:
		return elapsed, "mixed"
	case o.stale:
		return elapsed, "stale"
	case o.hit:
		return elapsed, "hit"
	case o.miss:
		return elapsed, "miss"
	default:
		return elapsed, "unknown"
	}
}
