package provider

import (
	"context"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/common/singledo"
	P "github.com/metacubex/mihomo/constant/provider"
)

// Each listener run owns its timers, active tests and in-flight deduplication.
// Manual health checks retain the provider's lifetime, including while stopped.
type checkSession struct {
	ctx    context.Context
	cancel context.CancelFunc
	once   *singledo.Single[struct{}]
}

func newCheckSession(parent context.Context) *checkSession {
	ctx, cancel := context.WithCancel(parent)
	return &checkSession{ctx: ctx, cancel: cancel, once: singledo.NewSingle[struct{}](time.Second)}
}

func (bp *baseProvider) checks() *HealthCheck  { return bp.healthCheck }
func (bp *baseProvider) AutomaticHealthCheck() { bp.healthCheck.checkAutomatic() }

// PauseHealthChecks also prepares a newly parsed profile before Initial runs.
// No global registry keeps obsolete providers alive.
func PauseHealthChecks(providers map[string]P.ProxyProvider) {
	for _, pd := range providers {
		if p, ok := pd.(interface{ checks() *HealthCheck }); ok {
			hc := p.checks()
			hc.mu.Lock()
			if hc.automatic != nil {
				adapter.ProbeSessionFrom(hc.automatic.ctx).Stop()
				hc.automatic.cancel()
				hc.automatic = nil
			}
			hc.mu.Unlock()
		}
	}
}

// ResumeHealthChecks is idempotent. A selection change wakes a previously
// unused lazy provider without restarting every provider in the profile.
func ResumeHealthChecks(providers map[string]P.ProxyProvider, selected map[string]string) {
	session := new(adapter.ProbeSession)
	for name, preferred := range selected {
		if p, ok := providers[name].(interface{ checks() *HealthCheck }); ok {
			p.checks().resume(preferred, true, session)
		}
	}
	for name, pd := range providers {
		if _, active := selected[name]; active {
			continue
		}
		if p, ok := pd.(interface{ checks() *HealthCheck }); ok {
			p.checks().resume("", false, session)
		}
	}
}

func (hc *HealthCheck) resume(preferred string, selected bool, session *adapter.ProbeSession) {
	if !hc.auto() {
		return
	}
	hc.mu.Lock()
	hc.preferred = preferred
	run := hc.automatic
	if run == nil {
		run = newCheckSession(session.Bind(hc.ctx))
		hc.automatic = run
		hc.lastTouch.Store(time.Time{})
		go hc.process(run)
		if !selected && !hc.lazy {
			// Give a selected path the first slots before eager groups arrive.
			time.AfterFunc(250*time.Millisecond, func() { hc.runAutomatic(run, "") })
		}
	}
	hc.mu.Unlock()
	if selected {
		hc.demand(preferred)
	}
}

// Non-FlClash consumers retain the original eager initial check. In FlClash
// the profile is paused until the selections and the listeners are ready.
func (hc *HealthCheck) initialCheck() {
	hc.mu.Lock()
	run := hc.automatic
	hc.mu.Unlock()
	if run != nil {
		go hc.process(run)
		go hc.runAutomatic(run, "")
	}
}

func (hc *HealthCheck) process(run *checkSession) {
	ticker := time.NewTicker(hc.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			if !hc.lazy || time.Since(hc.lastTouch.Load()) < hc.interval {
				hc.runAutomatic(run, "")
			}
		case <-run.ctx.Done():
			return
		}
	}
}

func (hc *HealthCheck) providerUpdated() {
	hc.mu.Lock()
	run := hc.automatic
	hc.mu.Unlock()
	if run != nil && (!hc.lazy || time.Since(hc.lastTouch.Load()) < hc.interval) {
		go hc.runAutomatic(run, "")
	}
}

func (hc *HealthCheck) touch() { hc.demand("") }

func (hc *HealthCheck) demand(preferred string) {
	if !hc.auto() {
		return
	}
	now := time.Now()
	if now.Sub(hc.lastTouch.Swap(now)) < hc.interval {
		return
	}
	hc.mu.Lock()
	run := hc.automatic
	hc.mu.Unlock()
	if run != nil {
		go hc.runAutomatic(run, preferred)
	}
}
