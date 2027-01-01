package dns

import (
	"context"
	"hash/maphash"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/common/lru"
	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/component/uplink"
	D "github.com/miekg/dns"
)

// Only the Mac host opts in. This history identifies recent CNAME targets,
// never stores address data, and is separate from the optional MCP observer.
var learnAliases atomic.Bool

func EnableWakeAliases() { learnAliases.Store(true) }

type aliasHistory struct {
	once   sync.Once
	seed   maphash.Seed
	recent *lru.LruCache[uint64, bool]
}

func (h *aliasHistory) init() {
	h.once.Do(func() {
		h.seed = maphash.MakeSeed()
		h.recent = lru.New(lru.WithSize[uint64, bool](256), lru.WithAge[uint64, bool](300))
	})
}

func (h *aliasHistory) key(name string) uint64 {
	h.init()
	return maphash.String(h.seed, strings.ToLower(D.Fqdn(name)))
}

func (h *aliasHistory) learn(q D.Question, answer *D.Msg) {
	if answer == nil || answer.Rcode != D.RcodeSuccess || answer.Truncated {
		return
	}
	name := q.Name
	for _, rr := range answer.Answer {
		a, ok := rr.(*D.CNAME)
		if !ok || a.Hdr.Class != D.ClassINET || !strings.EqualFold(name, a.Hdr.Name) || a.Target == "" || strings.EqualFold(name, a.Target) {
			continue
		}
		name = a.Target
		k := h.key(name)
		h.recent.Set(k, true)
	}
}

type aliasAttempt struct {
	start      time.Time
	controlled bool
}

func (h *aliasHistory) attempt(ctx context.Context, q D.Question) *aliasAttempt {
	if !resolver.IsTunAddressQuery(ctx, q) || uplink.Current() != nil {
		return nil
	}
	k := h.key(q.Name)
	if _, ok := h.recent.Get(k); !ok {
		return nil
	}
	return &aliasAttempt{start: time.Now()}
}

// One retry per resolver and question for a single confirmed link edge.
// Duplicate requests share only the new exchange. Never reset unrelated
// singleflight calls or replay a query from outside the wake transition.
const maxAliasRetries = 4

type wakeAliasKey struct {
	r *Resolver
	q D.Question
}
type wakeAliasCall struct {
	done chan struct{}
	msg  *D.Msg
	err  error
}
type AliasWindow struct {
	ctx       context.Context
	cancel    context.CancelFunc
	ready     chan struct{}
	mu        sync.Mutex
	recovered time.Time
	calls     map[wakeAliasKey]*wakeAliasCall
}

var activeAlias atomic.Pointer[AliasWindow]

func NewAliasWindow() *AliasWindow {
	ctx, cancel := context.WithCancel(context.Background())
	return &AliasWindow{ctx: ctx, cancel: cancel, ready: make(chan struct{}), calls: make(map[wakeAliasKey]*wakeAliasCall)}
}
func (w *AliasWindow) Arm() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.ctx.Err() == nil && uplink.Current() == nil {
		activeAlias.CompareAndSwap(nil, w)
	}
}
func (w *AliasWindow) Recover() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if activeAlias.Load() != w || !w.recovered.IsZero() || w.ctx.Err() != nil {
		return
	}
	w.recovered = time.Now()
	close(w.ready)
	time.AfterFunc(time.Second, w.Stop)
}
func (w *AliasWindow) Stop() {
	w.mu.Lock()
	defer w.mu.Unlock()
	activeAlias.CompareAndSwap(w, nil)
	w.cancel()
}

func (r *Resolver) retryAlias(ctx context.Context, m *D.Msg, a *aliasAttempt, first error, trace *resolver.WakeDNSQuery) (*D.Msg, error) {
	w := activeAlias.Load()
	if w == nil || uplink.Current() != nil || !resolver.TransientDNSFailure(first) {
		trace.Finish("retry_skip", nil, first)
		return nil, first
	}
	w.mu.Lock()
	late := !w.recovered.IsZero() && !a.start.Before(w.recovered)
	w.mu.Unlock()
	if late {
		trace.Finish("retry_skip", nil, first)
		return nil, first
	}
	deadline, ok := ctx.Deadline()
	if !ok || time.Until(deadline) < 150*time.Millisecond || ctx.Err() != nil {
		trace.Finish("retry_budget", nil, first)
		return nil, first
	}
	trace.Finish("retry_wait", nil, first)
	// Reserve at least 150ms of the original relay budget for the new attempt.
	wait, cancel := context.WithDeadline(ctx, deadline.Add(-150*time.Millisecond))
	defer cancel()
	select {
	case <-w.ready:
	case <-wait.Done():
		trace.Finish("retry_budget", nil, wait.Err())
		return nil, first
	case <-w.ctx.Done():
		trace.Finish("retry_skip", nil, w.ctx.Err())
		return nil, first
	}
	q := m.Question[0]
	key := wakeAliasKey{r, q}
	key.q.Name = strings.ToLower(q.Name)
	w.mu.Lock()
	if w.ctx.Err() != nil || wait.Err() != nil || activeAlias.Load() != w || uplink.Current() != nil || time.Since(w.recovered) > time.Second {
		w.mu.Unlock()
		trace.Finish("retry_skip", nil, first)
		return nil, first
	}
	c, joined := w.calls[key]
	if !joined {
		if len(w.calls) >= maxAliasRetries {
			w.mu.Unlock()
			trace.Finish("retry_limit", nil, first)
			return nil, first
		}
		c = &wakeAliasCall{done: make(chan struct{})}
		w.calls[key] = c
	}
	w.mu.Unlock()
	if joined {
		trace.Finish("retry_join", nil, nil)
	} else {
		trace.Finish("retry", nil, nil)
		// Bypass the old singleflight only for this key. Preserve upstream
		// selection, fallback and cache rules, and cap the fresh attempt at 1s.
		sub, stop := context.WithTimeout(ctx, time.Second)
		defer stop()
		request := m.Copy()
		go func() {
			defer close(c.done)
			if sub.Err() != nil || w.ctx.Err() != nil || uplink.Current() != nil {
				c.err = context.Canceled
				return
			}
			start := time.Now()
			c.msg, c.err = r.ipExchange(sub, request)
			if sub.Err() != nil {
				c.msg, c.err = nil, sub.Err()
			}
			trace.Upstream(start, c.msg, c.err)
			if c.err == nil && c.msg != nil && w.ctx.Err() == nil {
				putMsgToCache(r.cache, q, c.msg)
			}
		}()
		ctx = sub
	}
	select {
	case <-c.done:
		trace.Finish("retry_done", c.msg, c.err)
		if c.err != nil || c.msg == nil || ctx.Err() != nil || w.ctx.Err() != nil {
			return nil, first
		}
		reply := c.msg.Copy()
		reply.Id = m.Id
		reply.Question = append([]D.Question(nil), m.Question...)
		return reply, nil
	case <-ctx.Done():
		trace.Finish("retry_budget", nil, ctx.Err())
	case <-w.ctx.Done():
		trace.Finish("retry_skip", nil, w.ctx.Err())
	}
	return nil, first
}
