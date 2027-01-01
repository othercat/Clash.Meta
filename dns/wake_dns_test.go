package dns

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/resolver"
	icontext "github.com/metacubex/mihomo/context"
	D "github.com/miekg/dns"
)

type syntheticAnswer struct{}

func (syntheticAnswer) Address() string  { return "private.invalid" }
func (syntheticAnswer) ResetConnection() {}
func (syntheticAnswer) ExchangeContext(_ context.Context, m *D.Msg) (*D.Msg, error) {
	r := new(D.Msg).SetReply(m)
	r.Answer = []D.RR{&D.CNAME{Hdr: D.RR_Header{Name: m.Question[0].Name, Ttl: 31, Class: D.ClassINET, Rrtype: D.TypeCNAME}, Target: "private.invalid."}, &D.A{Hdr: D.RR_Header{Name: "private.invalid.", Ttl: 45, Class: D.ClassINET, Rrtype: D.TypeA}, A: net.IPv4(192, 0, 2, 1)}}
	return r, nil
}

func TestWakeDNSCacheAndRefresh(t *testing.T) {
	r := NewResolverFromClient(syntheticAnswer{})
	q := new(D.Msg).SetQuestion("www.apple.com.", D.TypeA)
	events := make(chan resolver.WakeDNSRecord, 24)
	resolver.SetWakeDNSHook(func(e resolver.WakeDNSRecord) { events <- e })
	defer resolver.SetWakeDNSHook(nil)
	ctx := context.Background()
	if _, err := r.ExchangeContext(ctx, q); err != nil {
		t.Fatal(err)
	}
	if _, err := r.ExchangeContext(ctx, q); err != nil {
		t.Fatal(err)
	}
	seq := []string{"in", "upstream", "resolved", "in", "resolved"}
	for i, step := range seq {
		select {
		case row := <-events:
			if row.Step != step || row.Target != "apple" || row.Path != "internal" {
				t.Fatalf("bad record %d", i)
			}
			if i == 1 && (row.Addresses != 1 || row.Aliases != 1 || row.TTL != 31) {
				t.Fatal("answer shape")
			}
			if i == 2 && row.Cache != "miss" || i == 4 && (row.Cache != "hit" || row.RemainingMS <= 0) {
				t.Fatal("cache state")
			}
		case <-time.After(time.Second):
			t.Fatal("missing event")
		}
	}
	// An expired CNAME-only cached result is distinct from a healthy refresh.
	m, _ := syntheticAnswer{}.ExchangeContext(ctx, q)
	m.Answer = m.Answer[:1]
	r.cache.SetWithExpire(q.Question[0].String(), m, time.Now().Add(-time.Second))
	stale, err := r.ExchangeContext(ctx, q)
	if err != nil || len(stale.Answer) != 1 {
		t.Fatal("stale response changed")
	}
	got := map[string]resolver.WakeDNSRecord{}
	for i := 0; i < 3; i++ {
		select {
		case row := <-events:
			got[row.Step] = row
		case <-time.After(time.Second):
			t.Fatal("refresh not reported")
		}
	}
	a, b := got["resolved"], got["upstream"]
	if a.Cache != "stale" || a.RemainingMS >= 0 || a.Addresses != 0 || a.Aliases != 1 || b.Addresses != 1 || a.ID != b.ID {
		t.Fatal("refresh was attributed to caller")
	}
}

func TestWakeDNSTunRelay(t *testing.T) {
	old := resolver.DefaultService
	defer func() { resolver.DefaultService = old; resolver.SetWakeDNSHook(nil) }()
	var rows []resolver.WakeDNSRecord
	resolver.SetWakeDNSHook(func(v resolver.WakeDNSRecord) { rows = append(rows, v) })
	resolver.DefaultService = &Service{handler: func(c *icontext.DNSContext, q *D.Msg) (*D.Msg, error) {
		c.SetType(icontext.DNSTypeFakeIP)
		return syntheticAnswer{}.ExchangeContext(c, q)
	}}
	ctx := context.Background()
	msg := new(D.Msg).SetQuestion("wWw.Apple.Com.", D.TypeA)
	packet, _ := msg.Pack()
	answer, write, err := resolver.RelayTunDNSPacket(ctx, packet, make([]byte, 2048))
	if err != nil || len(rows) != 1 {
		t.Fatal("unexpected ingress")
	}
	var decoded D.Msg
	if decoded.Unpack(answer) != nil || decoded.Id != msg.Id || len(decoded.Answer) != 2 {
		t.Fatal("payload changed")
	}
	write.Written(nil)
	if len(rows) != 2 || rows[1].Path != "tun_udp" || rows[1].Step != "sent" || rows[1].Source != "fakeip" || rows[1].Cache != "none" {
		t.Fatal("transport result")
	}
	_, alias := resolver.BeginWakeDNS(ctx, new(D.Msg).SetQuestion("private.invalid.", D.TypeA), "tun_tcp")
	if alias == nil || rows[2].Target != "apple_alias" {
		t.Fatal("associated CNAME not observed")
	}
	alias.Written(nil, nil, errors.New("private.invalid"))
	if rows[3].Step != "write_failed" || rows[3].Failure != "other" {
		t.Fatal("write failure")
	}
	resolver.DefaultService = &Service{handler: func(*icontext.DNSContext, *D.Msg) (*D.Msg, error) { return nil, context.DeadlineExceeded }}
	answer, write, err = resolver.RelayTunDNSPacket(ctx, packet, make([]byte, 2048))
	if err != nil || decoded.Unpack(answer) != nil || decoded.Rcode != D.RcodeServerFailure {
		t.Fatal("expected SERVFAIL")
	}
	write.Written(nil)
	if rows[5].Failure != "timeout" || rows[5].RCode != D.RcodeServerFailure || rows[5].Step != "sent" {
		t.Fatal("missing error")
	}
	for _, row := range rows {
		if strings.Contains(row.Target, "private") {
			t.Fatal("privacy")
		}
	}
}

func TestWakeDNSFilterAndRetirement(t *testing.T) {
	ctx := context.Background()
	q := new(D.Msg).SetQuestion("www.google.com.", D.TypeA)
	if _, a := resolver.BeginWakeDNS(ctx, q, "listener"); a != nil {
		t.Fatal("off by default")
	}
	count := 0
	resolver.SetWakeDNSHook(func(resolver.WakeDNSRecord) { count++ })
	defer resolver.SetWakeDNSHook(nil)
	for _, domain := range []string{"secret.invalid.", "www.apple.com.private.", "apple.com."} {
		if _, v := resolver.BeginWakeDNS(ctx, new(D.Msg).SetQuestion(domain, D.TypeA), "listener"); v != nil {
			t.Fatal("unrelated name")
		}
	}
	_, v := resolver.BeginWakeDNS(ctx, q, "listener")
	resolver.SetWakeDNSHook(func(resolver.WakeDNSRecord) { count++ })
	v.Finish("sent", nil, nil)
	if count != 1 {
		t.Fatal("event crossed capture generations")
	}
}
