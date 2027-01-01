package tunnel

import (
	"context"
	"errors"
	"hash/maphash"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
)

// TCPDiagnostic contains no addresses, host names, rule payloads, proxy names
// or free-form error strings. Keys are comparable only within one capture.
type TCPDiagnostic struct {
	Started                                                 time.Time
	Socket                                                  dialer.SocketTiming
	DialEnd                                                 time.Time
	Request, Rule, Outcome, Failure, LastRetry              string
	Target, Route, Exit                                     uint32
	Attempts                                                int
	Preprocess, Resolve, Match, Dial, EarlyWrite, RetryWait time.Duration
	WaitPeek                                                time.Duration
	ResolveResult, Cache, DialCache                         string
	DialDNS                                                 time.Duration // part of Dial, never add it to the total
	Setup, FirstUpload, FirstReply, Total                   time.Duration
}

type diagnosticSink struct {
	seed   maphash.Seed
	report func(TCPDiagnostic)
}

var tcpDiagnostics atomic.Pointer[diagnosticSink]

// SetTCPDiagnosticHook installs a nonblocking sink. Stopping or replacing it
// also invalidates pending observations from the previous capture.
func SetTCPDiagnosticHook(report func(TCPDiagnostic)) {
	if report == nil {
		tcpDiagnostics.Store(nil)
		return
	}
	tcpDiagnostics.Store(&diagnosticSink{seed: maphash.MakeSeed(), report: report})
}

type tcpTrace struct {
	TCPDiagnostic
	sink                              *diagnosticSink
	matching, dialing, attempt, ready time.Time
	dns, dialDNS                      resolver.DNSObservation
	sockets                           dialer.SocketObservation
	upload                            atomic.Int64 // elapsed nanoseconds + 1, zero until first upload
	reported                          bool         // download side only until Relay has joined both directions
	earlyFailed                       bool
}

func startTCPTrace() *tcpTrace {
	s := tcpDiagnostics.Load()
	if s == nil {
		return nil
	}
	return &tcpTrace{sink: s, TCPDiagnostic: TCPDiagnostic{
		Started: time.Now(),
		Cache:   "unknown", DialCache: "unknown", ResolveResult: "skipped",
		FirstUpload: -1, FirstReply: -1,
	}}
}

func (t *tcpTrace) key(s string) uint32 {
	if s == "" {
		return 0
	}
	return uint32(maphash.String(t.sink.seed, s))
}

func diagnosticError(err error) string {
	var ne net.Error
	switch {
	case err == nil:
		return ""
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused"
	case errors.Is(err, syscall.ECONNRESET):
		return "reset"
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH):
		return "unreachable"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "eof"
	case errors.Is(err, resolver.ErrIPNotFound):
		return "no_address"
	default:
		// Some adapters wrap errors as text. Preserve only a known reason.
		s := strings.ToLower(err.Error())
		switch {
		case strings.HasSuffix(s, "timeout"), strings.HasSuffix(s, "deadline exceeded"):
			return "timeout"
		case strings.HasSuffix(s, "connection reset by peer"):
			return "reset"
		case strings.HasSuffix(s, "connection refused"):
			return "refused"
		case strings.HasSuffix(s, ": eof"):
			return "eof"
		case strings.HasSuffix(s, "no such host"):
			return "no_address"
		}
		return "other"
	}
}

func (t *tcpTrace) beginMatch(m *C.Metadata) {
	t.matching = time.Now()
	t.Preprocess = t.matching.Sub(t.Started)
	t.Target = t.key(m.RuleHost())
	if t.Target == 0 && m.DstIP.IsValid() {
		t.Target = t.key(m.DstIP.String())
	}
}

func (t *tcpTrace) resolved(start time.Time, err error) {
	t.Resolve += time.Since(start)
	_, t.Cache = t.dns.Snapshot()
	t.ResolveResult = diagnosticError(err)
	if err == nil {
		t.ResolveResult = "ok"
	}
}

func (t *tcpTrace) matched(p C.Proxy, rule C.Rule) {
	t.Match = time.Since(t.matching) - t.Resolve
	if rule != nil {
		t.Rule = rule.RuleType().String()
	}
	if p != nil {
		t.Route = t.key(p.Name())
	}
}

func (t *tcpTrace) endDial() {
	t.RetryWait = time.Since(t.dialing) - t.Dial - t.EarlyWrite - t.WaitPeek
	t.DialDNS, t.DialCache = t.dialDNS.Snapshot()
	t.Socket = t.sockets.Snapshot()
}

func (t *tcpTrace) relay(id string, chain C.Chain, early bool) {
	t.ready = time.Now()
	t.Setup = t.ready.Sub(t.Started)
	t.Request = id
	t.Exit = t.key(chain.Last())
	if early {
		t.upload.Store(1)
	}
	if chain.Last() == "REJECT" || chain.Last() == "REJECT-DROP" {
		t.finish("rejected", nil)
	}
}

func (t *tcpTrace) payload(upload bool) {
	if upload {
		t.upload.CompareAndSwap(0, int64(time.Since(t.ready))+1)
		return
	}
	t.finish("reply", nil)
}

func (t *tcpTrace) finish(outcome string, err error) {
	if t == nil || t.reported {
		return
	}
	t.reported = true
	if tcpDiagnostics.Load() != t.sink {
		return
	}
	now := time.Now()
	t.Total = now.Sub(t.Started)
	if outcome == "dial_failed" && t.earlyFailed {
		outcome = "early_write_failed"
	}
	t.Outcome, t.Failure = outcome, diagnosticError(err)
	if t.ready.IsZero() {
		t.Setup = t.Total
	} else {
		wait := now.Sub(t.ready)
		if n := t.upload.Load(); n > 0 {
			t.FirstUpload = time.Duration(n - 1)
		} else if outcome == "no_reply" {
			t.Outcome = "no_payload"
		}
		if outcome == "reply" {
			t.FirstReply = wait
		}
	}
	if t.Socket.Redial == "" {
		t.sink.report(t.TCPDiagnostic)
		return
	}
	event, sink := t.TCPDiagnostic, t.sink
	event.Socket.FinishRedial(func(sample dialer.RedialDetail) {
		if tcpDiagnostics.Load() != sink {
			return
		}
		event.Socket.Fresh = sample
		sink.report(event)
	})
}
