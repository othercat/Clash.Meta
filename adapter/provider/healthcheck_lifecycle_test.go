package provider

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
)

func scheduledGroup(t *testing.T, name string, lazy bool, ps ...C.Proxy) *CompatibleProvider {
	t.Helper()
	hc := NewHealthCheck(ps, "http://fixture.invalid", 5000, 300, lazy, nil)
	group, err := NewCompatibleProvider(name, ps, hc)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = group.Close() })
	return group
}

func receiveProbe(t *testing.T, ch <-chan string, want string) {
	t.Helper()
	select {
	case got := <-ch:
		if got != want {
			t.Fatalf("probe %q, want %q", got, want)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("missing probe %q", want)
	}
}

func noProbes(t *testing.T, ch <-chan string) {
	t.Helper()
	select {
	case got := <-ch:
		t.Fatalf("unexpected probe %q", got)
	case <-time.After(50 * time.Millisecond):
	}
}

func TestListenerOwnsInitialUpdateFailureAndDemandProbes(t *testing.T) {
	events := make(chan string, 24)
	node := func(name string) C.Proxy {
		return &probeTestProxy{run: func(context.Context) (uint16, error) {
			events <- name
			return 1, nil
		}}
	}
	jp := scheduledGroup(t, "JP", true, node("jp"))
	region := scheduledGroup(t, "region", true, node("region"))
	providers := map[string]P.ProxyProvider{"JP": jp, "region": region}
	PauseHealthChecks(providers)
	for _, pd := range providers {
		if err := pd.Initial(); err != nil {
			t.Fatal(err)
		}
	}
	region.Touch()
	region.setProxies([]C.Proxy{node("updated")})
	jp.AutomaticHealthCheck()
	noProbes(t, events)
	jp.HealthCheck() // explicit API call is still usable
	receiveProbe(t, events, "jp")
	selected := map[string]string{"JP": "same-name"}
	ResumeHealthChecks(providers, selected)
	receiveProbe(t, events, "jp")
	ResumeHealthChecks(providers, selected)
	noProbes(t, events)
	region.Touch()
	region.Touch()
	receiveProbe(t, events, "updated")
	noProbes(t, events)
	PauseHealthChecks(providers)
	ResumeHealthChecks(providers, selected)
	receiveProbe(t, events, "jp") // a rapid restart gets a fresh session
	PauseHealthChecks(providers)
}

func TestStopCancelsActiveAndWaitingChecksAcrossProviders(t *testing.T) {
	events := make(chan string, 60)
	var started, active, peak atomic.Int32
	run := func(ctx context.Context) (uint16, error) {
		started.Add(1)
		n := active.Add(1)
		for old := peak.Load(); old < n; old = peak.Load() {
			if peak.CompareAndSwap(old, n) {
				break
			}
		}
		events <- "start"
		<-ctx.Done()
		active.Add(-1)
		events <- "stop"
		return 0, ctx.Err()
	}
	providers := map[string]P.ProxyProvider{}
	for _, name := range []string{"a", "b", "c"} {
		var proxies []C.Proxy
		for i := 0; i < 10; i++ {
			proxies = append(proxies, &probeTestProxy{run: run})
		}
		providers[name] = scheduledGroup(t, name, true, proxies...)
	}
	PauseHealthChecks(providers)
	ResumeHealthChecks(providers, map[string]string{"a": "", "b": "", "c": ""})
	for i := 0; i < adapter.OrdinaryProbeLimit; i++ {
		receiveProbe(t, events, "start")
	}
	noProbes(t, events)
	PauseHealthChecks(providers)
	for i := 0; i < adapter.OrdinaryProbeLimit; i++ {
		receiveProbe(t, events, "stop")
	}
	noProbes(t, events)
	if started.Load() != 4 || peak.Load() != 4 || active.Load() != 0 {
		t.Fatalf("started=%d peak=%d active=%d", started.Load(), peak.Load(), active.Load())
	}
}

func TestInactiveEagerGroupAndCancelledStartup(t *testing.T) {
	events := make(chan string, 10)
	g := scheduledGroup(t, "eager", false, &probeTestProxy{run: func(context.Context) (uint16, error) { events <- "eager"; return 1, nil }})
	providers := map[string]P.ProxyProvider{"eager": g}
	PauseHealthChecks(providers)
	if err := g.Initial(); err != nil {
		t.Fatal(err)
	}
	g.healthCheck.providerUpdated()
	noProbes(t, events)
	ResumeHealthChecks(providers, nil)
	PauseHealthChecks(providers)
	time.Sleep(275 * time.Millisecond)
	noProbes(t, events)
	ResumeHealthChecks(providers, nil)
	receiveProbe(t, events, "eager")
	PauseHealthChecks(providers)
}
