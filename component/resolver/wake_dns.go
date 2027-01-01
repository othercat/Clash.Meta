package resolver

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	D "github.com/miekg/dns"
)

// WakeDNSRecord is a closed, address-free summary. It never contains question
// names, packet IDs, answer data, upstream addresses or raw error strings.
type WakeDNSRecord struct {
	Started, Ended time.Time
	ID             uint64
	// References exist only for this observer. The chain contains CNAME
	// targets in traversal order, excluding the question itself.
	NodeRef                                           uint8
	ChainRefs                                         [8]uint8
	CaptureUS                                         int64
	Target, QType, Path, Step, Source, Cache, Failure string
	ElapsedUS, RemainingMS                            int64
	RCode, Addresses, Aliases                         int
	TTL                                               uint32
	Truncated                                         bool
}

type wakeDNSSink struct {
	send func(WakeDNSRecord)
	seq  atomic.Uint64
	mu   sync.Mutex
	// Only aliases actually reached from a designated question, in memory
	// for this capture. No arbitrary client domains are registered.
	nodes   map[string]wakeNode
	started time.Time
}

type wakeNode struct {
	label string
	ref   uint8
}

var wakeDNSHook atomic.Pointer[wakeDNSSink]

// SetWakeDNSHook installs one temporary observer. Replacing it invalidates
// outstanding lookups, including refreshes finishing after capture stops.
func SetWakeDNSHook(send func(WakeDNSRecord)) {
	if send == nil {
		wakeDNSHook.Store(nil)
		return
	}
	wakeDNSHook.Store(&wakeDNSSink{send: send, started: time.Now(), nodes: map[string]wakeNode{
		"www.apple.com": {"apple", 1}, "www.google.com": {"google", 2},
	}})
}

func (s *wakeDNSSink) node(name, learn string) wakeNode {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.nodes[name]
	if n.ref == 0 && name != "" && learn != "" && len(s.nodes) < 34 {
		n = wakeNode{strings.TrimSuffix(learn, "_alias") + "_alias", uint8(len(s.nodes) + 1)}
		s.nodes[name] = n
	}
	return n
}

type wakeDNSKey struct{}
type WakeDNSQuery struct {
	sink          *wakeDNSSink
	base          WakeDNSRecord // immutable once published to a background lookup
	name          string
	source, cache string
	remaining     int64
	refresh       bool
}

// Refresh preserves the capture and question id but never shares mutable
// packet metadata with the transport finishing the foreground response.
func (t *WakeDNSQuery) Refresh() *WakeDNSQuery {
	if t == nil {
		return nil
	}
	return &WakeDNSQuery{sink: t.sink, base: t.base, name: t.name, source: "raw", cache: "none", refresh: true}
}

func (t *WakeDNSQuery) Context(ctx context.Context) context.Context {
	if t == nil {
		return ctx
	}
	return context.WithValue(ctx, wakeDNSKey{}, t)
}
func WakeDNSFrom(ctx context.Context) *WakeDNSQuery {
	if wakeDNSHook.Load() == nil {
		return nil
	}
	t, _ := ctx.Value(wakeDNSKey{}).(*WakeDNSQuery)
	return t
}

func BeginWakeDNS(ctx context.Context, m *D.Msg, path string) (context.Context, *WakeDNSQuery) {
	s := wakeDNSHook.Load()
	if s == nil || m == nil || len(m.Question) != 1 || m.Question[0].Qclass != D.ClassINET {
		return ctx, nil
	}
	q := m.Question[0]
	var kind string
	switch q.Qtype {
	case D.TypeA:
		kind = "a"
	case D.TypeAAAA:
		kind = "aaaa"
	case D.TypeHTTPS:
		kind = "https"
	default:
		return ctx, nil
	}
	name := strings.ToLower(strings.TrimSuffix(q.Name, "."))
	n := s.node(name, "")
	if n.ref == 0 {
		return ctx, nil
	}
	r := WakeDNSRecord{ID: s.seq.Add(1), Started: time.Now(), Target: n.label, NodeRef: n.ref, QType: kind, Path: path, Step: "in", Source: "none", Cache: "none", Failure: "none", RCode: -1}
	r.CaptureUS = r.Started.Sub(s.started).Microseconds()
	t := &WakeDNSQuery{sink: s, name: name, base: r, source: "none", cache: "none"}
	s.send(r)
	return t.Context(ctx), t
}

func (t *WakeDNSQuery) Source(src string) {
	if t == nil {
		return
	}
	switch src {
	case "fakeip", "host", "raw":
		t.source = src
	default:
		t.source = "local"
	}
}
func (t *WakeDNSQuery) CacheState(hit bool, expires time.Time) {
	if t == nil {
		return
	}
	t.cache = "miss"
	if hit {
		left := time.Until(expires)
		t.remaining = left.Milliseconds()
		t.cache = "hit"
		if left < 0 {
			t.cache = "stale"
		}
	}
}

var (
	ErrUpstreamServfail = errors.New("server failure: SERVFAIL")
	ErrUpstreamRefused  = errors.New("server failure: REFUSED")
)

// Only transport failures and a transient server failure qualify.
// A negative reply, a policy refusal or an unknown error is final.
func TransientDNSFailure(err error) bool {
	switch wakeDNSFailure(err) {
	case "timeout", "network", "closed", "servfail":
		return true
	}
	return false
}

// DNSDeadline includes transport timeouts that do not wrap context.DeadlineExceeded.
func DNSDeadline(err error) bool { return wakeDNSFailure(err) == "timeout" }

func wakeDNSFailure(err error) string {
	if err == nil {
		return "none"
	}
	var te net.Error
	switch {
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &te) && te.Timeout():
		return "timeout"
	case errors.Is(err, ErrUpstreamRefused):
		return "refused"
	case errors.Is(err, ErrUpstreamServfail):
		return "servfail"
	case errors.Is(err, syscall.ENETDOWN), errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.EADDRNOTAVAIL):
		return "network"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, net.ErrClosed), errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.EPIPE):
		return "closed"
	case errors.Is(err, ErrIPNotFound):
		return "no_address"
	default:
		return "other"
	}
}

// A background refresh only reads immutable fields, even after the caller
// has received a stale answer. Cache state belongs to the caller's record.
func (t *WakeDNSQuery) Upstream(start time.Time, m *D.Msg, err error) {
	if t == nil {
		return
	}
	r := t.base
	r.Step = "upstream"
	r.Started = start
	r.Source = "raw"
	t.emit(r, m, err)
}
func (t *WakeDNSQuery) Finish(step string, m *D.Msg, err error) {
	if t == nil {
		return
	}
	r := t.base
	r.Source = t.source
	r.Cache = t.cache
	r.RemainingMS = t.remaining
	r.Step = step
	if t.refresh && step == "shared" {
		r.Step = "refresh_shared"
	}
	t.emit(r, m, err)
}
func (t *WakeDNSQuery) emit(r WakeDNSRecord, m *D.Msg, err error) {
	if wakeDNSHook.Load() != t.sink {
		return
	}
	r.Ended = time.Now()
	r.CaptureUS = r.Ended.Sub(t.sink.started).Microseconds()
	r.ElapsedUS = r.Ended.Sub(r.Started).Microseconds()
	r.Failure = wakeDNSFailure(err)
	if m != nil {
		r.RCode = m.Rcode
		r.Truncated = m.Truncated
		chainLen := 0
		expected := t.name
		for i, rr := range m.Answer {
			if i == 0 || rr.Header().Ttl < r.TTL {
				r.TTL = rr.Header().Ttl
			}
			switch a := rr.(type) {
			case *D.A:
				if r.QType == "a" {
					r.Addresses++
				}
			case *D.AAAA:
				if r.QType == "aaaa" {
					r.Addresses++
				}
			case *D.CNAME:
				r.Aliases++
				if !strings.EqualFold(strings.TrimSuffix(a.Hdr.Name, "."), expected) {
					continue
				}
				expected = strings.ToLower(strings.TrimSuffix(a.Target, "."))
				node := t.sink.node(expected, r.Target)
				if chainLen < len(r.ChainRefs) && node.ref != 0 {
					r.ChainRefs[chainLen] = node.ref
					chainLen++
				}
			}
		}
		if len(m.Answer) == 0 {
			for _, rr := range m.Ns {
				if soa, ok := rr.(*D.SOA); ok {
					r.TTL = soa.Hdr.Ttl
					if r.TTL > soa.Minttl {
						r.TTL = soa.Minttl
					}
					break
				}
			}
		}
	}
	t.sink.send(r)
}

func (t *WakeDNSQuery) Written(m *D.Msg, lookupErr, writeErr error) {
	if t == nil {
		return
	}
	if writeErr != nil {
		t.Finish("write_failed", m, writeErr)
		return
	}
	t.Finish("sent", m, lookupErr)
}
