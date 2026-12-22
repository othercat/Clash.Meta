package provider

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/uplink"
	C "github.com/metacubex/mihomo/constant"
)

type sampleProxy struct {
	*probeTestProxy
	name string
}

func (p *sampleProxy) Name() string { return p.name }

func TestCellularSampleRotatesWithPreferredFirst(t *testing.T) {
	hc := &HealthCheck{}
	ps := make([]C.Proxy, 7)
	for i := range ps {
		ps[i] = &sampleProxy{name: fmt.Sprint(i)}
	}
	for i := 0; i < 3; i++ {
		got := hc.mobileSample("one", ps, "0")
		if len(got) != 3 || got[0] != ps[0] || got[1] != ps[1+i*2] || got[2] != ps[2+i*2] {
			t.Fatal("wrong rotation", i)
		}
	}
	if hc.mobileSample("two", ps, "")[0] != ps[0] {
		t.Fatal("shared URL cursor")
	}
	if len(hc.mobileSample("one", ps[:1], "")) != 1 {
		t.Fatal("short list")
	}
}

func TestCellularProviderFlowAndManualBypass(t *testing.T) {
	uplink.SetCellular("en28")
	defer uplink.SetCellular("")
	var calls atomic.Int32
	ch := make(chan string, 20)
	var proxies []C.Proxy
	for _, name := range []string{"aa", "b", "cc", "d", "ee", "f"} {
		n := name
		proxies = append(proxies, &sampleProxy{&probeTestProxy{run: func(ctx context.Context) (uint16, error) {
			calls.Add(1)
			ch <- n
			return 9, nil
		}}, name})
	}
	hc := NewHealthCheck(proxies, "http://fixture.invalid", 1000, 300, true, nil)
	defer hc.close()
	start := time.Now()
	hc.runAutomatic(hc.automatic, "ee")
	if calls.Load() != 3 || <-ch != "ee" {
		t.Fatal("selection or sample size", calls.Load())
	}
	if time.Since(start) < 3900*time.Millisecond {
		t.Fatal("probes not paced")
	}
	hc.check()
	if calls.Load() != 9 {
		t.Fatal("manual test was sampled", calls.Load())
	}
	uplink.SetCellular("")
	// The normal one-second coalescing window begins at completion,
	// not at the start of the paced batch. Do not force a burst on switch.
	hc.checkAutomatic()
	if calls.Load() != 9 {
		t.Fatal("network change bypassed the duplicate suppression window")
	}
	time.Sleep(1050 * time.Millisecond)
	hc.checkAutomatic()
	if calls.Load() != 15 {
		t.Fatal("normal Wi-Fi not restored", calls.Load())
	}
}

func TestCellularFilterBeforeSampling(t *testing.T) {
	uplink.SetCellular("en28")
	defer uplink.SetCellular("")
	var count atomic.Int32
	var proxies []C.Proxy
	for _, name := range []string{"a", "b", "c", "d", "pick"} {
		n := name
		proxies = append(proxies, &sampleProxy{&probeTestProxy{run: func(ctx context.Context) (uint16, error) {
			if n != "pick" {
				t.Error("filter bypassed", n)
			}
			count.Add(1)
			return 1, nil
		}}, name})
	}
	hc := NewHealthCheck(proxies, "", 1000, 300, true, nil)
	defer hc.close()
	hc.registerHealthCheckTask("http://fixture.invalid", nil, "^pick$", 300)
	hc.runAutomatic(hc.automatic, "b")
	if count.Load() != 1 {
		t.Fatal("filtered-out target")
	}
}
